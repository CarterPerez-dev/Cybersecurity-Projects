/*
view.hpp

Declares View, which turns the statistics into the screen in the terminal

View::render() builds an FTXUI element from a StatsSnapshot. The element keeps
a pointer to the ScrollPosition and corrects the position each time it is
drawn, so the position has to outlive it. Nothing locks the position, which
is why only the thread that draws and handles the keys may use it.

Key exports:
  View - render() is the only function for other files
  CaptureState - Elapsed time, whether the capture is over, why it ended early
  ScrollPosition - First visible line and column, moved by the keys

Connects to:
  view.cpp - implements View and ScrollPosition::move()
  protocolStats.hpp - StatsSnapshot
  main.cpp - owns the position and calls render() and move()
*/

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
	std::string error;
};

struct ScrollPosition {
	int line = 0;
	int column = 0;
	int page_height = 0;

	void move(const ftxui::Event &key);
};

class View {
  public:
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

#endif
