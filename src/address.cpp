#include "address.hpp"

#include <cstdint>

namespace address {

static bool ipv4(std::string_view text, uint32_t &out) {
	out = 0;
	int parts = 0;
	size_t at = 0;
	while (at < text.size()) {
		uint32_t value = 0;
		const size_t start = at;
		while (at < text.size() && text[at] >= '0' && text[at] <= '9' && at - start < 4) {
			value = value * 10 + static_cast<uint32_t>(text[at++] - '0');
		}
		const size_t size = at - start;
		if (size == 0 || size > 3 || value > 255 || (size > 1 && text[start] == '0')) {
			return false;
		}
		out = out << 8 | value;
		parts++;
		if (at < text.size() && (text[at] != '.' || ++at == text.size())) {
			return false;
		}
	}
	return parts == 4;
}

static bool ipv6(std::string_view text, uint32_t &first) {
	uint32_t parts[8] = {};
	int count = 0, gap = -1;
	size_t at = 0;
	if (text.substr(0, 2) == "::") {
		gap = 0;
		at = 2;
	} else if (text.substr(0, 1) == ":") {
		return false;
	}
	while (at < text.size()) {
		const auto rest = text.substr(at);
		if (rest.find(':') == std::string_view::npos && rest.find('.') != std::string_view::npos) {
			uint32_t last = 0;
			if (count > 6 || !ipv4(rest, last)) {
				return false;
			}
			parts[count++] = last >> 16;
			parts[count++] = last & 0xFFFF;
			break;
		}
		uint32_t value = 0;
		const size_t start = at;
		for (; at < text.size() && text[at] != ':'; at++) {
			const char c = text[at], low = static_cast<char>(c | 0x20);
			const int digit = c >= '0' && c <= '9' ? c - '0' : low >= 'a' && low <= 'f' ? low - 'a' + 10 : -1;
			if (digit < 0 || at - start == 4) {
				return false;
			}
			value = value << 4 | static_cast<uint32_t>(digit);
		}
		if (at == start || count == 8) {
			return false;
		}
		parts[count++] = value;
		if (at == text.size()) {
			break;
		}
		if (++at == text.size()) { // one : at the end
			return false;
		}
		if (text[at] == ':') {
			if (gap >= 0) {
				return false;
			}
			gap = count;
			at++;
		}
	}
	first = gap == 0 ? 0 : parts[0];
	return gap < 0 ? count == 8 : count < 8;
}

int version(std::string_view text, bool *inside) {
	uint32_t value = 0;
	bool own = false;
	int found = 0;
	if (ipv4(text, value)) {
		found = 4;
		own = value >> 24 == 10 || value >> 20 == 0xAC1 || value >> 16 == 0xC0A8 || value >> 22 == 0x191; // 100.64/10
	} else if (ipv6(text, value)) {
		found = 6;
		own = value >> 9 == 0x7E || value >> 6 == 0x3FA; // fc00::/7, fe80::/10
	}
	if (inside) {
		*inside = own;
	}
	return found;
}

int network(std::string_view text) {
	const auto slash = text.find('/');
	const int found = version(text.substr(0, slash));
	if (!found || slash == std::string_view::npos) {
		return found;
	}
	const auto size = text.substr(slash + 1);
	uint32_t mask = 0;
	if (found == 4 && ipv4(size, mask)) {
		return (~mask & (~mask + 1)) == 0 || (mask & (mask + 1)) == 0 ? 4 : 0;
	}
	int bits = 0;
	for (const char c : size) {
		if (c < '0' || c > '9' || bits > 128) {
			return 0;
		}
		bits = bits * 10 + (c - '0');
	}
	return !size.empty() && bits <= (found == 4 ? 32 : 128) ? found : 0;
}

} // namespace address
