// Reads "<size> <origin>\n" and so many bytes of a zone file, over and over, and writes what it finds.
#include "zone.hpp"

#include <algorithm>
#include <cstdio>
#include <iostream>

static std::string plain(const std::string &text) {
	std::string out;
	char code[5];
	for (const char c : text) {
		if (static_cast<unsigned char>(c) < 0x20 || c == '\\') {
			std::snprintf(code, sizeof code, "\\x%02x", static_cast<unsigned>(c));
			out += code;
		} else {
			out += c;
		}
	}
	return out;
}

int main() {
	size_t size = 0;
	std::string origin;
	static const char *const LEVELS[] = {"error", "warning", "note"};
	while (std::cin >> size && std::getline(std::cin, origin)) {
		origin.erase(0, 1);
		std::string text(size, '\0');
		std::cin.read(&text[0], static_cast<std::streamsize>(size));
		const auto line = [&](size_t at) { return 1 + std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(at), '\n'); };
		for (const auto &record : zone::parse(text, origin).records) {
			std::cout << "R\t" << line(record.start) << '\t' << plain(record.name) << '\t' << record.ttl << '\t' << record.type << '\t'
			          << plain(zone::shown(record)) << '\n';
		}
		for (const auto &problem : zone::check(text, origin)) {
			std::cout << "P\t" << line(problem.start) << '\t' << LEVELS[static_cast<int>(problem.level)] << '\t' << plain(problem.message) << '\n';
		}
		std::cout << "=\n";
	}
}
