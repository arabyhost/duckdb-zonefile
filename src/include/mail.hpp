// SPF (RFC 7208), DKIM (RFC 6376, 8301, 8463) and DMARC (RFC 9989), as far as the text alone can tell
#pragma once
#include "zone.hpp"

#include <map>

namespace mail {

struct Fault {
	zone::Level level;
	std::string message;
};

using Faults = std::vector<Fault>;
using Others = std::map<std::string, std::string>; // the SPF records of the same zone, by name

bool is_spf(std::string_view text);
bool is_dmarc(std::string_view text);
bool almost_spf(std::string_view text); // begins like SPF, and is not

Faults spf(const std::string &text, const std::string &name, const Others &others);
Faults dmarc(const std::string &text, const std::string &name, const std::string &zone);
Faults dkim(const std::string &text);

} // namespace mail
