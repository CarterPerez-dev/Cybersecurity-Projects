/*
argsParse.hpp

Declares argsParser, which reads the command line

The constructor does all the parsing and throws for a mistake. After that, vm
holds the values under the long names of the options.

Connects to:
  argsParse.cpp - defines the options and the help text
  main.cpp - creates the parser first and takes the values out of vm
*/

#ifndef ARGSPARSE_HPP
#define ARGSPARSE_HPP
#include <boost/program_options.hpp>

namespace po = boost::program_options;
struct argsParser {
	po::options_description desc;
	po::variables_map vm;
	void print_help() const;

	argsParser(int argc, char **argv);
};

#endif
