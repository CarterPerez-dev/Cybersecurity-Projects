/*
©AngelaMos | 2026
session.hpp

Terminal session for a program under test

Starts the analyzer in a terminal of its own, presses keys, and reads what it writes to the screen.
Every session has 30 seconds. After that, shows() gives up and finish() kills
the program.

Key exports:
  Session - One run of a program, screen holds all that it has written
  LARGE_TERMINAL - Size for tests that look at the screen without scrolling

Connects to:
  test_analyzer.cpp - runs the analyzer in it, and cat as the reader of a pipe
*/

#ifndef SESSION_HPP
#define SESSION_HPP

#include <algorithm>
#include <array>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <poll.h>
#include <pty.h>
#include <stdexcept>
#include <string>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

struct TerminalSize {
	uint16_t columns;
	uint16_t rows;
};

constexpr TerminalSize LARGE_TERMINAL{.columns = 230, .rows = 70};

class Session {
  public:
	Session(const std::string &program, std::vector<std::string> arguments,
			TerminalSize terminal_size = LARGE_TERMINAL) {
		const winsize size = to_winsize(terminal_size);
		child = forkpty(&terminal, nullptr, nullptr, &size);
		if (child == -1) {
			throw std::runtime_error("Couldn't open a terminal");
		}
		if (child == 0) {
			std::signal(SIGPIPE, SIG_DFL);
			arguments.insert(arguments.begin(), program);
			std::vector<char *> argv(arguments.size() + 1, nullptr);
			std::transform(arguments.begin(), arguments.end(), argv.begin(),
						   [](auto &argument) { return argument.data(); });
			execv(program.c_str(), argv.data());
			_exit(127);
		}
	}
	~Session() {
		if (!finished) {
			kill(child, SIGKILL);
			waitpid(child, nullptr, 0);
		}
		close(terminal);
	}
	Session(const Session &) = delete;
	Session &operator=(const Session &) = delete;

	void press(const std::string &key) const {
		if (write(terminal, key.data(), key.size()) != static_cast<ssize_t>(key.size())) {
			throw std::runtime_error("Couldn't press a key");
		}
	}

	void resize(TerminalSize terminal_size) const {
		const winsize size = to_winsize(terminal_size);
		if (ioctl(terminal, TIOCSWINSZ, &size) == -1) {
			throw std::runtime_error("Couldn't resize the terminal");
		}
	}

	void send_signal(int number) const { kill(child, number); }

	bool shows(const std::string &text) {
		while (screen.find(text) == std::string::npos) {
			if (!read_output()) {
				return false;
			}
		}
		return true;
	}

	bool shows_interface() const { return screen.find(ENTER_FULL_SCREEN) != std::string::npos; }

	bool closes_interface() { return shows(LEAVE_FULL_SCREEN); }

	void finish() {
		while (read_output()) {
		}
		int status = 0;
		rusage usage{};
		if (std::chrono::steady_clock::now() >= deadline) {
			kill(child, SIGKILL);
		}
		wait4(child, &status, 0, &usage);
		finished = true;
		exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
		cpu_seconds = seconds(usage.ru_utime) + seconds(usage.ru_stime);
	}

	std::string screen;
	int exit_code = 0;
	double cpu_seconds = 0.0;

  private:
	static constexpr const char *ENTER_FULL_SCREEN = "\x1b[?1049h";
	static constexpr const char *LEAVE_FULL_SCREEN = "\x1b[?1049l";

	static winsize to_winsize(TerminalSize terminal_size) {
		winsize size{};
		size.ws_row = terminal_size.rows;
		size.ws_col = terminal_size.columns;
		return size;
	}

	static double seconds(const timeval &time) {
		return static_cast<double>(time.tv_sec) + static_cast<double>(time.tv_usec) / 1e6;
	}

	bool read_output() {
		const auto left =
			std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
		pollfd input{.fd = terminal, .events = POLLIN, .revents = 0};
		if (left <= 0 || poll(&input, 1, static_cast<int>(left)) != 1) {
			return false;
		}
		std::array<char, 65536> chunk{};
		const ssize_t size = read(terminal, chunk.data(), chunk.size());
		if (size <= 0) {
			return false;
		}
		screen.append(chunk.data(), static_cast<std::size_t>(size));
		return true;
	}

	std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
	pid_t child = -1;
	int terminal = -1;
	bool finished = false;
};

#endif
