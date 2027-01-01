/*
main.cpp

Entry point: runs one capture and shows it in the terminal

A pcap file is read to its end before the screen opens. In a live capture,
application_thread rebuilds the screen every 200 ms, while FTXUI draws it and
handles the keys on the main thread. Ctrl+C closes the screen like q does,
and from then on it is ignored until the exports are written. So is the
signal that a pipe sends when its reader has left, which would end the program
without a word. Every error ends as a message on stderr and exit code 1. A capture that breaks off does
so too, but only after the exports, and an export that fails does not keep the
other one from being written, because a live capture cannot be repeated.

Connects to:
  argsParse.hpp, filter.hpp - read the options and build the BPF expression
  pcapCapture.hpp - PcapCapture fills the Stats
  protocolStats.hpp - Stats, its exports and check_export_path()
  view.hpp - View builds the screen from a snapshot of the Stats
*/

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
#include <filesystem>
#include <ftxui/component/component.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <functional>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
constexpr std::chrono::milliseconds REFRESH_INTERVAL{200};

void report(const std::string &error) { std::cerr << "Error: " << error << '\n'; }

void update_tables(Stats &stats) {
	stats.update_packets();
	stats.update_application_stats();
	stats.update_transport_stats();
	stats.update_ip_stats(10);
	stats.update_pairs();
}

int run(int argc, char **argv) {
	const argsParser parser(argc, argv);

	Stats stats;
	PcapCapture capture;

	if (parser.vm.contains("help")) {
		parser.print_help();
		return EXIT_SUCCESS;
	}
	if (parser.vm.contains("interfaces")) {
		capture.initialize();
		capture.print_interfaces();
		return EXIT_SUCCESS;
	}
	const int count = parser.vm["count"].as<int>();
	const int limit = parser.vm["limit"].as<int>();
	const int time = parser.vm["time"].as<int>();
	std::string filterString;

	std::vector<filter> filters;
	if (parser.vm.contains("filter")) {
		const auto &f = parser.vm["filter"].as<std::vector<std::string>>();
		for (const auto &x : f) {
			filters.push_back(parse(x));
			filterString += x + " ";
		}
	}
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

	capture.set_capabilities(source, count, expression, limit, &stats);
	stats.set_ip_order(parser.vm["sort"].as<SortField>(), parser.vm["order"].as<SortOrder>());

	std::atomic<bool> capture_finished = isOffline;
	std::atomic<bool> ui_running = true;
	if (isOffline) {
		capture.start_offline(source);
		update_tables(stats);
	} else {
		capture.start();
	}

	for (const char *option : {"csv", "json"}) {
		if (parser.vm.contains(option)) {
			const auto &path = parser.vm[option].as<std::string>();
			if (isOffline && std::filesystem::exists(path) && std::filesystem::equivalent(source, path)) {
				throw std::runtime_error("Cannot overwrite input capture with " + path);
			}
			check_export_path(path);
		}
	}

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
				if (capture_finished) {
					stats.finish_bandwidth();
				}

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

	std::signal(SIGINT, SIG_IGN);
	std::signal(SIGTERM, SIG_IGN);
	std::signal(SIGPIPE, SIG_IGN);
	screen.Loop(component);

	ui_running = false;
	if (application_thread.joinable()) {
		application_thread.join();
	}
	capture.stop();
	if (!isOffline) {
		stats.finish_bandwidth();
	}

	std::vector<std::string> failures;
	const auto attempt = [&failures](const std::function<void()> &write) {
		try {
			write();
		} catch (const std::exception &e) {
			failures.emplace_back(e.what());
		}
	};
	if (parser.vm.contains("csv")) {
		attempt([&] { stats.export_csv(parser.vm["csv"].as<std::string>()); });
	}
	if (parser.vm.contains("json")) {
		attempt([&] { stats.export_json(parser.vm["json"].as<std::string>()); });
	}
	if (!capture.get_error().empty()) {
		failures.push_back(source + ": " + capture.get_error());
	}

	for (const std::string &failure : failures) {
		report(failure);
	}
	return failures.empty() ? EXIT_SUCCESS : EXIT_FAILURE;
}
} // namespace

int main(int argc, char **argv) {
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		report(e.what());
		return EXIT_FAILURE;
	}
}
