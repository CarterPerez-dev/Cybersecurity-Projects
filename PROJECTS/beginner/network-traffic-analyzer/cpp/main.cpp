#include "include/TUI/view.hpp"
#include "include/capture/pcapCapture.hpp"
#include "include/cli/argsParse.hpp"
#include "include/cli/filter.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <ftxui/component/component.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr std::chrono::milliseconds REFRESH_INTERVAL{200};

void update_tables(Stats &stats) {
	stats.update_packets();
	stats.update_application_stats();
	stats.update_transport_stats();
	stats.update_ip_stats(10);
	stats.update_pairs();
}

int run(int argc, char **argv) {
	/* initializing the command line parser */
	const argsParser parser(argc, argv);

	/* initialize stats */
	Stats stats;
	/* initialize capture */
	PcapCapture capture;

	/* check helper flags */
	if (parser.vm.contains("help")) {
		parser.print_help();
		return EXIT_SUCCESS;
	}
	if (parser.vm.contains("interfaces")) {
		capture.initialize();
		capture.print_interfaces();
		return EXIT_SUCCESS;
	}
	/* take the arguments of the flags into variables */
	const int count = parser.vm["count"].as<int>();
	const int limit = parser.vm["limit"].as<int>();
	const int time = parser.vm["time"].as<int>();
	std::string filterString;

	/* get a filter, use vector for multiple  */
	std::vector<filter> filters;
	if (parser.vm.contains("filter")) {
		const auto &f = parser.vm["filter"].as<std::vector<std::string>>();
		for (const auto &x : f) {
			filters.push_back(parse(x));
			filterString += x + " ";
		}
	}
	/* converting the filter to a pcap readable string */
	const std::string expression = get_bpf_filter(filters);

	const bool isOffline = parser.vm.contains("offline");
	std::string source;
	if (isOffline) {
		source = parser.vm["offline"].as<std::string>();
	} else if (parser.vm.contains("interface")) {
		source = parser.vm["interface"].as<std::string>();
	} else {
		capture.initialize();
		source = capture.default_interface();
	}

	/* set the flags to capture engine */
	capture.set_capabilities(source, count, expression, limit, &stats);
	stats.set_ip_order(parser.vm["sort"].as<SortField>(), parser.vm["order"].as<SortOrder>());

	std::atomic<bool> capture_finished = isOffline;
	std::atomic<bool> ui_running = true;
	/* if we capture packets offline, we read the file in full, then print the result */
	if (isOffline) {
		capture.start_offline(source);
		update_tables(stats);
	}
	/* otherwise start live capture */
	else {
		capture.start();
	}

	/* a live capture cannot be repeated, so a wrong path has to come up now and not when it is over */
	for (const char *option : {"csv", "json"}) {
		if (parser.vm.contains(option)) {
			check_export_path(parser.vm[option].as<std::string>());
		}
	}

	/* UI */
	// Timer
	const auto begin = std::chrono::steady_clock::now();
	const auto deadline = begin + std::chrono::seconds(time);
	auto screen = ftxui::ScreenInteractive::Fullscreen();

	ScrollPosition position;
	std::mutex render_mtx;
	ftxui::Element current_render =
		isOffline
			? View::render(stats.get_snapshot(), source, filterString,
						   {.timer = std::chrono::seconds(0), .finished = true, .error = capture.get_error()}, position)
			: ftxui::text("Starting capture...");

	auto component = ftxui::Renderer([&] {
		std::lock_guard<std::mutex> lock(render_mtx);
		return current_render;
	});

	component |= ftxui::CatchEvent([&](const ftxui::Event &e) {
		if (e == ftxui::Event::Character('q') || e == ftxui::Event::Escape) {
			ui_running = false;
			screen.Exit();
			return true;
		}
		position.move(e);
		return true;
	});
	std::thread application_thread;
	if (!isOffline) {
		application_thread = std::thread([&] {
			while (!capture_finished && ui_running) {

				const auto now = std::chrono::steady_clock::now();
				CaptureState state;
				state.timer = std::chrono::duration_cast<std::chrono::seconds>(now - begin);

				if (now >= deadline || !capture.isRunning()) {
					capture.stop();
					state.finished = true;
					state.error = capture.get_error();
					capture_finished = true;
				}

				update_tables(stats);
				stats.update_bandwidth();

				ftxui::Element new_frame = View::render(stats.get_snapshot(), source, filterString, state, position);
				{
					std::lock_guard<std::mutex> lock(render_mtx);
					current_render = new_frame;
				}
				if (ui_running) {
					screen.PostEvent(ftxui::Event::Custom);
				}

				if (!capture_finished) {
					std::this_thread::sleep_until(std::min(now + REFRESH_INTERVAL, deadline));
				}
			}
		});
	}

	/* while the screen is open, FTXUI has its own handlers for these two and closes the screen. It puts back what
	   was there before, and a second Ctrl+C must not end the program until the exports are written */
	std::signal(SIGINT, SIG_IGN);
	std::signal(SIGTERM, SIG_IGN);
	screen.Loop(component);

	ui_running = false;
	if (application_thread.joinable()) {
		application_thread.join();
	}
	capture.stop();

	// Export stats if needed
	if (parser.vm.contains("csv")) {
		stats.export_csv(parser.vm["csv"].as<std::string>());
	}
	if (parser.vm.contains("json")) {
		stats.export_json(parser.vm["json"].as<std::string>());
	}

	if (!capture.get_error().empty()) {
		throw std::runtime_error(source + ": " + capture.get_error());
	}
	return EXIT_SUCCESS;
}
} // namespace

int main(int argc, char **argv) {
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		std::cerr << "Error: " << e.what() << '\n';
		return EXIT_FAILURE;
	}
}
