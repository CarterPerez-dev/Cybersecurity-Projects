#include "../../include/TUI/view.hpp"
#include "ftxui/dom/node.hpp"
#include "ftxui/dom/table.hpp"
#include "ftxui/util/autoreset.hpp"
#include <algorithm>
#include <format>
#include <memory>
#include <utility>
#include <vector>

using namespace ftxui;

namespace {
constexpr int COLUMNS_PER_KEY = 10;
constexpr int SCROLL_INDICATOR_WIDTH = 1;
constexpr const char *KEYS = "Arrow and page keys scroll, press 'q' or Esc to exit.";

/**
 * Shows the part of a larger element that starts at the scroll position.
 *
 * SetBox() runs several times before a frame is drawn, and the first sizes are preliminary. So the
 * position may only be corrected in Render(), or one of them would throw the user back to the top.
 */
class Viewport : public Node {
  public:
	Viewport(Element content, int content_width, ScrollPosition *position)
		: Node(unpack(std::move(content))), content_width(content_width), position(position) {}

	void SetBox(Box box) override {
		Node::SetBox(box);
		const int width = box.x_max - box.x_min + 1;
		const int height = box.y_max - box.y_min + 1;
		const int content_height = children_[0]->requirement().min_y;

		visible.line = std::clamp(position->line, 0, std::max(0, content_height - height));
		visible.column = std::clamp(position->column, 0, std::max(0, content_width - width));
		visible.page_height = height;

		box.x_min -= visible.column;
		box.x_max = box.x_min + std::max(width, content_width) - 1;
		box.y_min -= visible.line;
		box.y_max = box.y_min + std::max(height, content_height) - 1;
		children_[0]->SetBox(box);
	}

	void Render(Screen &screen) override {
		*position = visible;
		const AutoReset<Box> stencil(&screen.stencil, Box::Intersection(box_, screen.stencil));
		Node::Render(screen);
	}

  private:
	int content_width;
	ScrollPosition *position;
	ScrollPosition visible;
};
} // namespace

void ScrollPosition::move(const Event &key) {
	if (key == Event::ArrowDown) {
		++line;
	} else if (key == Event::ArrowUp) {
		--line;
	} else if (key == Event::PageDown) {
		line += page_height;
	} else if (key == Event::PageUp) {
		line -= page_height;
	} else if (key == Event::ArrowRight) {
		column += COLUMNS_PER_KEY;
	} else if (key == Event::ArrowLeft) {
		column -= COLUMNS_PER_KEY;
	}
}

/**
 * @brief Renders the whole screen.
 *
 * Header and footer are always visible. The panels between them flow like words in a text: as many
 * next to each other as the terminal is wide, the others below. A panel is never narrowed, because
 * FTXUI would cut off the ends of its numbers.
 */
ftxui::Element View::render(const StatsSnapshot &data, const std::string &source, const std::string &filter,
							const CaptureState &state, ScrollPosition &position) {
	const Elements panels{
		render_table("Transport protocols", data.transport_rows),
		render_table("Application protocols", data.app_rows),
		render_table("Top communication pairs", data.pairs_rows),
		render_table("Top IP addresses", data.rows),
		render_bandwidth(data),
		render_table("Packets", data.packets_rows),
	};

	int widest_panel = 0;
	for (const Element &panel : panels) {
		panel->ComputeRequirement();
		widest_panel = std::max(widest_panel, panel->requirement().min_x);
	}
	const Element body =
		std::make_shared<Viewport>(hflow(panels) | vscroll_indicator, widest_panel + SCROLL_INDICATOR_WIDTH, &position);

	return vbox({
		render_header(data, source, filter),
		separator(),
		body | flex,
		separator(),
		render_footer(state),
	});
}
/**
 * @brief Renders top header section.
 *
 * Displays:
 *  - Application title
 *  - Active interface or capture file
 *  - Active filter
 *  - Traffic summary
 */
ftxui::Element View::render_header(const StatsSnapshot &data, const std::string &source, const std::string &filter) {
	return hbox({
			   vbox({
				   text("Network Traffic Analyzer") | bold,
				   text("Source: " + source),
				   text("Filter: " + filter),
			   }) | xflex,
			   separator(),
			   render_stats(data) | xflex_grow,
		   }) |
		   border;
}

ftxui::Element View::render_stats(const StatsSnapshot &data) {
	const std::string dropped = data.dropped ? std::format(", {} dropped", *data.dropped) : "";
	return vbox({text("=== Traffic summary ===") | bold,
				 text(std::format("Total packets: {} ({} skipped{})", data.total_p, data.skipped, dropped)),
				 text(std::format("Total bytes  : {:.2f} MB", static_cast<double>(data.total_b) / BYTES_PER_MB))});
}

ftxui::Element View::render_footer(const CaptureState &state) {
	if (!state.error.empty()) {
		return paragraphAlignCenter(std::format("Capture ended early ({}): {}. {}", state.timer, state.error, KEYS)) |
			   bold | color(Color::Red);
	}
	if (state.finished) {
		return paragraphAlignCenter(std::format("Capture finished ({}). {}", state.timer, KEYS)) | bold |
			   color(Color::Yellow);
	}
	return paragraphAlignCenter(std::format("time: {}. {}", state.timer, KEYS));
}

ftxui::Element View::render_table(const std::string &title, const std::vector<std::vector<std::string>> &rows) {
	Table table(rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== " + title + " ===") | bold, table.Render()}) | border;
}
/**
 * @brief Renders bandwidth graph.
 *
 * Displays last 50 samples, smoothed.
 * Scales dynamically based on the highest of them.
 */

ftxui::Element View::render_bandwidth(const StatsSnapshot &data) {

	GraphFunction fn = [data](int width, int height) {
		std::vector<int> output(width, 0);

		if (data.bandwidth_history.size() < 2) {
			return output;
		}

		const size_t n = data.bandwidth_history.size();
		const size_t start = n > 50 ? n - 50 : 0;

		double max_bw = 1.0;
		for (size_t i = start; i < n; ++i) {
			max_bw = std::max(max_bw, data.bandwidth_history[i].smoothed);
		}

		for (int x = 0; x < width; ++x) {
			const double t = static_cast<double>(x) / static_cast<double>(width - 1);

			const double idx_f = static_cast<double>(start) + t * static_cast<double>(n - start - 1);
			const size_t i0 = static_cast<size_t>(idx_f);
			const size_t i1 = std::min(i0 + 1, n - 1);

			const double frac = idx_f - static_cast<double>(i0);
			const double bw =
				data.bandwidth_history[i0].smoothed * (1.0 - frac) + data.bandwidth_history[i1].smoothed * frac;

			const double v = bw / max_bw;
			output[x] = static_cast<int>(v * static_cast<double>(height - 1));
		}

		return output;
	};
	return vbox({
			   text(std::format(" Bandwidth: {:.2f} KB/s, max: {:.2f} KB/s", data.bandwidth / BYTES_PER_KB,
								data.max_bandwidth / BYTES_PER_KB)) |
				   bold,
			   graph(fn) | size(HEIGHT, EQUAL, 20) | size(WIDTH, EQUAL, 60) | border | color(Color::Green),
		   }) |
		   border;
}
