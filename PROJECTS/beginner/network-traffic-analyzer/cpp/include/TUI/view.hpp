#ifndef VIEW_HPP
#define VIEW_HPP
#include "../stats/protocolStats.hpp"
#include <chrono>
#include <ftxui/component/event.hpp>
#include <ftxui/dom/elements.hpp>
#include <string>
#include <vector>

struct CaptureState {
	std::chrono::seconds timer{0};
	bool finished = false;
	/* why the capture ended early, empty if it did not */
	std::string error;
};

/* not protected by a mutex, only the thread that draws and handles the keys may use it */
struct ScrollPosition {
	int line = 0;
	int column = 0;
	int page_height = 0;

	void move(const ftxui::Event &key);
};

class View {
  public:
	/* the element reads and corrects the position whenever it is drawn, so the position has to outlive it */
	static ftxui::Element render(const StatsSnapshot &data, const std::string &source, const std::string &filter,
								 const CaptureState &state, ScrollPosition &position);

  private:
	static ftxui::Element render_header(const StatsSnapshot &data, const std::string &source,
										const std::string &filter);
	static ftxui::Element render_stats(const StatsSnapshot &data);

	static ftxui::Element render_table(const std::string &title, const std::vector<std::vector<std::string>> &rows);
	static ftxui::Element render_bandwidth(const StatsSnapshot &data);

	static ftxui::Element render_footer(const CaptureState &state);
};

#endif // VIEW_HPP
