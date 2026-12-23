// IPv4 and IPv6 addresses
#pragma once
#include <string_view>

namespace address {

// 4, 6, or 0 when it is not an address. `inside` tells whether it works only in a network of one's own.
int version(std::string_view text, bool *inside = nullptr);
// The same with /24 at its end, as SPF has it
int network(std::string_view text);

} // namespace address
