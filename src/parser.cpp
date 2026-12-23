#include "zone.hpp"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <optional>
#include <utility>

namespace zone {

static const char *const TYPES[] = {
    "A",          "AAAA",  "AFSDB",  "ALIAS",  "ANAME", "APL",    "CAA",   "CDNSKEY", "CDS",   "CERT",  "CNAME", "CSYNC",
    "DHCID",      "DLV",   "DNAME",  "DNSKEY", "DS",    "EUI48",  "EUI64", "HINFO",   "HIP",   "HTTPS", "IPSECKEY",
    "KEY",        "KX",    "LOC",    "MX",     "NAPTR", "NS",     "NSEC",  "NSEC3",   "NSEC3PARAM", "OPENPGPKEY",
    "PTR",        "RP",    "RRSIG",  "SIG",    "SMIMEA", "SOA",   "SPF",   "SRV",     "SSHFP", "SVCB",  "TA",    "TKEY",
    "TLSA",       "TSIG",  "TXT",    "URI",    "ZONEMD"};

static bool digit(char c) {
	return c >= '0' && c <= '9';
}

std::string lower(std::string_view text) {
	std::string out(text);
	for (auto &c : out) {
		c = c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
	}
	return out;
}

std::string upper(std::string_view text) {
	std::string out(text);
	for (auto &c : out) {
		c = c >= 'a' && c <= 'z' ? static_cast<char>(c - 32) : c;
	}
	return out;
}

bool all_digits(std::string_view text) {
	return !text.empty() && std::all_of(text.begin(), text.end(), digit);
}

bool ends_with(std::string_view text, std::string_view end) {
	return text.size() >= end.size() && text.substr(text.size() - end.size()) == end;
}

// The characters behind \. and \065
std::string unescape(std::string_view text) {
	std::string out;
	for (size_t i = 0; i < text.size(); i++) {
		if (text[i] != '\\' || i + 1 == text.size()) {
			out += text[i];
		} else if (i + 3 < text.size() && all_digits(text.substr(i + 1, 3))) {
			const int code = ((text[i + 1] - '0') * 100 + (text[i + 2] - '0') * 10 + text[i + 3] - '0') & 255;
			if (code < 128) {
				out += static_cast<char>(code);
			} else { // the text stays UTF-8
				out += static_cast<char>(0xC0 | code >> 6);
				out += static_cast<char>(0x80 | (code & 0x3F));
			}
			i += 3;
		} else {
			out += text[++i];
		}
	}
	return out;
}

// A name as DNS reads it, in small letters and without the dot at the end
std::string absolute(std::string_view name, const std::string &origin) {
	if (name == "@") {
		return origin;
	}
	if (ends_with(name, ".") && !ends_with(name, "\\.")) {
		return lower(name.substr(0, name.size() - 1));
	}
	return lower(name) + (origin.empty() ? "" : "." + lower(origin));
}

// 3600 or 1h30m. Nothing when it is not a time, or longer than DNS allows.
static std::optional<int64_t> seconds(std::string_view text) {
	int64_t total = 0, number = 0;
	bool have = false, unit = false;
	for (const char c : text) {
		if (digit(c)) {
			number = std::min<int64_t>(number * 10 + (c - '0'), int64_t(1) << 40);
			have = true;
			continue;
		}
		const char *units = "smhdw", *found = std::strchr(units, c | 0x20);
		if (!have || !found || !*found) {
			return {};
		}
		static const int64_t SIZE[] = {1, 60, 3600, 86400, 604800};
		total += number * SIZE[found - units];
		number = 0;
		have = false;
		unit = true;
	}
	if (have == unit) { // nothing at all, or a number after the last unit
		return {};
	}
	return unit ? total : number;
}

struct Entry {
	std::vector<Token> tokens;
	bool at_edge = true;
	std::string comment;
	size_t comment_start = 0, comment_end = 0;
};

static Problem error(const Token &where, std::string message) {
	return {where.start, where.end, Level::ERROR_, std::move(message)};
}

static std::vector<Entry> entries(std::string_view text, std::vector<Problem> &problems) {
	std::vector<Entry> out;
	Entry now;
	bool commented = false;
	size_t depth = 0, line_start = 0;
	std::optional<Token> opened;
	const std::string_view mark = "\xEF\xBB\xBF"; // the byte order mark
	const auto finish = [&] {
		if (!now.tokens.empty()) {
			out.push_back(std::move(now));
		}
		now = Entry();
		commented = false;
	};
	// One step inside a word or a text: a backslash takes the character after it along
	const auto step = [&](size_t i) {
		return i + (text[i] == '\\' && i + 1 < text.size() && text[i + 1] != '\n' ? 2 : 1);
	};
	for (size_t i = 0; i < text.size();) {
		const char c = text[i];
		if (c == '\n') {
			line_start = ++i;
			if (depth == 0) {
				finish();
			}
		} else if (std::strchr(" \t\r\f\v", c) && c) {
			i++;
		} else if (text.substr(i, 3) == mark) {
			i += 3;
		} else if (c == ';') {
			const size_t end = std::min(text.find('\n', i), text.size());
			if (!now.tokens.empty() && !commented) {
				commented = true;
				now.comment = std::string(text.substr(i, end - i));
				while (!now.comment.empty() && now.comment.back() == '\r') {
					now.comment.pop_back();
				}
				now.comment_start = i;
				now.comment_end = end;
			}
			i = end;
		} else if (c == '(') {
			depth++;
			if (!opened) {
				opened = Token {"(", i, i + 1, false};
			}
			i++;
		} else if (c == ')') {
			if (depth == 0) {
				problems.push_back(error({")", i, i + 1, false}, "This bracket closes nothing."));
			} else if (--depth == 0) {
				opened.reset();
			}
			i++;
		} else {
			const size_t start = i;
			Token token;
			if (c == '"') {
				i++;
				while (i < text.size() && text[i] != '"' && text[i] != '\n') {
					i = step(i);
				}
				i = std::min(i, text.size());
				const bool closed = i < text.size() && text[i] == '"';
				token = {std::string(text.substr(start + 1, i - start - 1)), start, i + closed, true};
				while (!token.text.empty() && token.text.back() == '\r') {
					token.text.pop_back();
				}
				if (!closed) {
					problems.push_back(error(token, "The closing quotation mark is missing."));
				}
				i += closed;
			} else {
				while (i < text.size() && !(text[i] && std::strchr(" \t\r\n;()\"", text[i]))) {
					i = step(i);
				}
				i = std::min(i, text.size());
				token = {std::string(text.substr(start, i - start)), start, i, false};
			}
			if (now.tokens.empty()) {
				now.at_edge = start == line_start || text.substr(line_start, start - line_start) == mark;
			}
			now.tokens.push_back(std::move(token));
		}
	}
	if (opened) {
		problems.push_back(error(*opened, "This bracket is never closed, so DNS reads the rest of the file as one record."));
	}
	finish();
	return out;
}

static bool is_type(const std::string &word) {
	const auto same = [&](const char *type) { return word == type; };
	return std::any_of(std::begin(TYPES), std::end(TYPES), same) ||
	       (word.compare(0, 4, "TYPE") == 0 && all_digits(std::string_view(word).substr(4)));
}

Zone parse(std::string_view text, std::string_view origin_given) {
	Zone zone;
	auto &problems = zone.problems;
	std::string origin = lower(origin_given);
	origin.erase(0, origin.find_first_not_of('.'));
	origin.erase(origin.find_last_not_of('.') + 1);
	if (origin.empty()) {
		origin = UNKNOWN;
	}
	zone.origin = origin;
	std::optional<int64_t> default_ttl, last_ttl;
	std::optional<Token> owner;
	std::string owner_origin;

	for (auto &entry : entries(text, problems)) {
		auto &tokens = entry.tokens;
		const Token first = tokens[0];
		if (entry.at_edge && first.text.compare(0, 1, "$") == 0 && !first.quoted) {
			const auto word = upper(first.text);
			std::optional<int64_t> time;
			if (word == "$ORIGIN" && tokens.size() > 1) {
				origin = absolute(tokens[1].text, origin);
				zone.origin = zone.origin == UNKNOWN ? origin : zone.origin;
			} else if (word == "$TTL" && tokens.size() > 1 && (time = seconds(tokens[1].text))) {
				default_ttl = time;
			} else if (word != "$INCLUDE" && word != "$GENERATE") {
				problems.push_back(error(first, "DNS does not know this instruction, or its value is missing."));
			}
			continue;
		}
		size_t at = 0;
		if (entry.at_edge) {
			owner = first;
			owner_origin = origin;
			at = 1;
		} else if (!owner) {
			problems.push_back(error(first, "The line begins with a space, so it belongs to the name above it, and there is none."));
			continue;
		}
		Record record;
		record.dns_class = "IN";
		std::optional<int64_t> ttl;
		bool known = false, told = false;
		for (size_t n = at; n < tokens.size(); n++) {
			const auto word = upper(tokens[n].text);
			if (is_type(word)) {
				record.kind = tokens[n];
				record.type = word;
				record.data.assign(tokens.begin() + static_cast<std::ptrdiff_t>(n) + 1, tokens.end());
				known = true;
				break;
			}
			const auto time = seconds(tokens[n].text);
			if (time && !ttl) {
				ttl = time;
			} else if (word == "IN" || word == "CH" || word == "HS" || word == "CS") {
				record.dns_class = word;
			} else {
				std::string message = "“" + tokens[n].text + "” is not a record type.";
				if (n == at && !entry.at_edge) {
					message = "The line begins with a space, so it belongs to the name above it and DNS reads “" + tokens[n].text +
					          "” as a record type. Remove the space if it is a name.";
				}
				problems.push_back(error(tokens[n], message));
				told = true;
				break;
			}
		}
		if (!known) {
			if (!told) {
				problems.push_back(error(tokens.back(), "The record type is missing."));
			}
			continue;
		}
		if (record.type == "SOA" && origin == UNKNOWN && ends_with(owner->text, ".")) {
			origin = zone.origin = owner_origin = absolute(owner->text, "");
		}
		last_ttl = ttl ? ttl : default_ttl ? default_ttl : last_ttl;
		record.ttl = last_ttl.value_or(-1);
		record.name = absolute(owner->text, owner_origin);
		record.owner_origin = owner_origin;
		record.owner = *owner;
		record.start = tokens.front().start;
		record.end = tokens.back().end;
		record.comment = entry.comment;
		record.comment_start = entry.comment_start;
		record.comment_end = entry.comment_end;
		if (record.data.empty()) {
			problems.push_back(error(record.kind, "Nothing follows the record type."));
		}
		// Names in the data belong to the origin of this place in the file, which may change later on
		record.origin = origin;
		zone.records.push_back(std::move(record));
	}
	return zone;
}

std::string txt(const Record &record) {
	std::string out;
	for (const auto &piece : record.data) {
		out += unescape(piece.text);
	}
	return out;
}

int target_place(std::string_view type) {
	for (const char *first : {"CNAME", "DNAME", "NS", "PTR", "ALIAS", "ANAME"}) {
		if (type == first) {
			return 0;
		}
	}
	return type == "MX" || type == "AFSDB" || type == "KX" || type == "HTTPS" || type == "SVCB" ? 1 : type == "SRV" ? 3 : -1;
}

std::string shown(const Record &record) {
	if (record.type == "TXT" || record.type == "SPF") {
		return txt(record);
	}
	std::string out;
	const int place = target_place(record.type);
	for (size_t i = 0; i < record.data.size(); i++) {
		const auto &token = record.data[i];
		const bool name = static_cast<int>(i) == place || ((record.type == "SOA" || record.type == "RP") && i < 2);
		out += i ? " " : "";
		if (token.quoted) {
			out += '"' + token.text + '"';
		} else if (name && token.text != ".") {
			const auto full = absolute(token.text, record.origin);
			out += full == UNKNOWN || ends_with(full, std::string(".") + UNKNOWN) ? token.text : full + ".";
		} else {
			out += token.text;
		}
	}
	return out;
}

} // namespace zone
