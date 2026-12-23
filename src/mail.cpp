#include "mail.hpp"

#include "address.hpp"

#include <algorithm>
#include <optional>
#include <set>

namespace mail {

using zone::ends_with;
using zone::lower;
using Level = zone::Level;

static constexpr int MOST_LOOKUPS = 10;
static const char *const BLANK = " \t\r\n\f\v";

static std::string strip(std::string_view text) {
	const auto start = text.find_first_not_of(BLANK);
	return start == std::string_view::npos ? "" : std::string(text.substr(start, text.find_last_not_of(BLANK) - start + 1));
}

static bool begins(std::string_view text, std::string_view with) {
	return text.substr(0, with.size()) == with;
}

static std::vector<std::string> words(std::string_view text) {
	std::vector<std::string> out;
	for (size_t at = text.find_first_not_of(BLANK); at != std::string_view::npos; at = text.find_first_not_of(BLANK, at)) {
		const auto end = std::min(text.find_first_of(BLANK, at), text.size());
		out.emplace_back(text.substr(at, end - at));
		at = end;
	}
	return out;
}

// What follows "v = name", or nothing
static std::optional<std::string> version(std::string_view text, std::string_view name) {
	auto low = lower(text);
	size_t at = 0;
	const auto blank = [&] { at = std::min(low.find_first_not_of(BLANK, at), low.size()); };
	const auto take = [&](std::string_view word) {
		const bool there = low.compare(at, word.size(), word) == 0;
		at += there ? word.size() : 0;
		return there;
	};
	blank();
	if (!take("v")) {
		return {};
	}
	blank();
	if (!take("=")) {
		return {};
	}
	blank();
	return take(name) ? std::optional<std::string>(low.substr(at)) : std::nullopt;
}

bool is_spf(std::string_view text) {
	const auto low = lower(text.substr(0, 7));
	return low == "v=spf1" || low == "v=spf1 ";
}

bool almost_spf(std::string_view text) {
	return version(text, "spf1").has_value();
}

bool is_dmarc(std::string_view text) {
	const auto rest = version(text, "dmarc1");
	if (!rest) {
		return false;
	}
	const char c = rest->empty() ? ' ' : (*rest)[0];
	return !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '_' || static_cast<unsigned char>(c) >= 0x80);
}

struct Term {
	char sign = 0;
	std::string word;  // a mechanism: all, include, ...
	std::string value; // with its : or /
	std::string modifier, modifier_value;
};

static Term read_term(const std::string &text) {
	Term term;
	const auto equals = text.find('=');
	if (equals != std::string::npos && equals > 0) {
		const auto name = lower(text.substr(0, equals));
		const auto fits = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'; };
		if (name[0] >= 'a' && name[0] <= 'z' && std::all_of(name.begin(), name.end(), fits)) {
			term.modifier = name;
			term.modifier_value = text.substr(equals + 1);
		}
	}
	const size_t start = std::string_view("+-~?").find(text[0]) != std::string_view::npos ? 1 : 0;
	const auto end = std::min(text.find_first_of(":/", start), text.size());
	const auto word = lower(text.substr(start, end - start));
	static const std::set<std::string> KNOWN = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"};
	if (KNOWN.count(word)) {
		term.sign = start ? text[0] : 0;
		term.word = word;
		term.value = text.substr(end);
	}
	return term;
}

// How many DNS questions a receiver has to ask, at least. Follows what the same zone holds.
static int lookups(const std::string &text, const Others &others, const std::set<std::string> &seen) {
	int total = 0;
	const auto terms = words(text);
	for (size_t i = 1; i < terms.size() && total <= 1000; i++) {
		const auto term = read_term(terms[i]);
		const auto &name = term.word.empty() ? term.modifier : term.word;
		static const std::set<std::string> ASKING = {"include", "a", "mx", "ptr", "exists", "redirect"};
		if (!ASKING.count(name)) {
			continue;
		}
		total++;
		if (name != "include" && name != "redirect") {
			continue;
		}
		auto target = lower(term.word.empty() ? term.modifier_value : term.value.substr(std::min<size_t>(1, term.value.size())));
		target.erase(target.find_last_not_of('.') + 1);
		const auto other = others.find(target);
		if (other != others.end() && !seen.count(target)) {
			auto more = seen;
			more.insert(target);
			total += lookups(other->second, others, more);
		}
	}
	return total;
}

Faults spf(const std::string &text, const std::string &name, const Others &others) {
	Faults out;
	const auto add = [&](Level level, const std::string &message) { out.push_back({level, message}); };
	const auto terms = words(text);
	std::string after;
	bool glued = false, redirect = false;
	for (size_t i = 1; i < terms.size(); i++) {
		const auto &whole = terms[i];
		const auto term = read_term(whole);
		redirect = redirect || begins(lower(whole), "redirect=");
		if (term.word.empty()) {
			if (term.modifier.empty()) {
				add(Level::ERROR_, "SPF does not know “" + whole + "”, so receivers reject the whole record.");
			} else if ((term.modifier == "redirect" || term.modifier == "exp") && term.modifier_value.empty()) {
				add(Level::ERROR_, "“" + whole + "” names no domain.");
			}
			continue;
		}
		const auto &word = term.word;
		const auto value = term.value.empty() ? "" : term.value.substr(1);
		const bool ip = word == "ip4" || word == "ip6";
		const auto low = lower(value);
		const bool ends_all = ends_with(low, "+all") || ends_with(low, "-all") || ends_with(low, "~all") || ends_with(low, "?all");
		const bool letters = std::any_of(low.begin(), low.end(), [](char c) { return c >= 'g' && c <= 'z'; });
		if (ip ? letters : ends_all || value.find(':') != std::string::npos) {
			glued = true;
			add(Level::ERROR_, "A space is missing in “" + whole + "”. DNS joins quoted pieces without one, so begin the second piece with a space.");
			continue;
		}
		if (!after.empty()) {
			add(Level::WARNING, "Nothing after “" + after + "” is read, so “" + whole + "” has no effect.");
			continue;
		}
		if (word == "all") {
			after = whole;
			if (term.sign == 0 || term.sign == '+') {
				add(Level::ERROR_, "“" + whole + "” lets every server in the world send mail as " + name + ". End with ~all or -all.");
			} else if (term.sign == '?') {
				add(Level::WARNING, "“?all” says nothing about other servers. End with ~all or -all.");
			}
		} else if (ip) {
			const int version = address::network(value);
			if (!version) {
				add(Level::ERROR_, "“" + value + "” is not an IPv" + word[2] + " address.");
			} else if (version != word[2] - '0') {
				const auto real = std::to_string(version);
				add(Level::ERROR_, "“" + value + "” is an IPv" + real + " address, write ip" + real + ".");
			}
		} else if ((word == "include" || word == "exists") && value.empty()) {
			add(Level::ERROR_, "“" + whole + "” names no domain.");
		} else if (word == "ptr") {
			add(Level::WARNING, "“ptr” is slow and unreliable, and the standard says not to use it.");
		}
	}
	if (after.empty() && !glued && !redirect) {
		add(Level::WARNING, "The record does not say what to do with other servers. End with ~all or -all.");
	}
	const int count = lookups(text, others, {name});
	if (count > MOST_LOOKUPS) {
		add(Level::ERROR_, "Receivers stop after 10 DNS lookups and reject the record. This one needs at least " + std::to_string(count) + ".");
	}
	return out;
}

struct Tag {
	std::string name;
	std::optional<std::string> value;
};

static std::vector<std::string> split(std::string_view text, char at) {
	std::vector<std::string> out(1);
	for (const char c : text) {
		if (c == at) {
			out.emplace_back();
		} else {
			out.back() += c;
		}
	}
	return out;
}

// The tag=value pairs of DKIM and DMARC, in order
static std::vector<Tag> tags(std::string_view text) {
	std::vector<Tag> out;
	for (const auto &part : split(text, ';')) {
		if (strip(part).empty()) {
			continue;
		}
		const auto equals = part.find('=');
		if (equals == std::string::npos) {
			out.push_back({strip(part), {}});
		} else {
			out.push_back({strip(part.substr(0, equals)), strip(part.substr(equals + 1))});
		}
	}
	return out;
}

// The domain of mailto:reports@example.com, or nothing
static std::string report_domain(const std::string &uri) {
	if (!begins(lower(uri), "mailto:") || uri.find_first_of(BLANK) != std::string::npos) {
		return "";
	}
	const auto at = uri.find('@');
	if (at == std::string::npos || at == 7) {
		return "";
	}
	auto domain = lower(uri.substr(at + 1));
	const auto limit = domain.find('!');
	if (limit != std::string::npos) { // the largest report that is welcome, like !10m
		auto size = domain.substr(limit + 1);
		if (!size.empty() && std::string_view("kmgt").find(size.back()) != std::string_view::npos) {
			size.pop_back();
		}
		if (!zone::all_digits(size)) {
			return "";
		}
		domain.erase(limit);
	}
	return domain.find('@') == std::string::npos ? domain : "";
}

Faults dmarc(const std::string &text, const std::string &name, const std::string &zone) {
	Faults out;
	const auto add = [&](Level level, const std::string &message) { out.push_back({level, message}); };
	const auto pairs = tags(text);
	if (pairs.empty() || pairs[0].name != "v" || pairs[0].value != "DMARC1") {
		add(Level::ERROR_, "A DMARC record has to begin with v=DMARC1, in exactly these letters. Receivers ignore this one.");
		return out;
	}
	static const std::map<std::string, std::vector<std::string>> VALUES = {
	    {"p", {"none", "quarantine", "reject"}}, {"sp", {"none", "quarantine", "reject"}}, {"np", {"none", "quarantine", "reject"}},
	    {"adkim", {"r", "s"}},                   {"aspf", {"r", "s"}},                     {"t", {"y", "n"}},
	    {"psd", {"y", "n", "u"}}};
	std::set<std::string> seen;
	for (size_t i = 1; i < pairs.size(); i++) {
		const auto &tag = pairs[i].name;
		const auto key = lower(tag);
		if (!pairs[i].value) {
			add(Level::ERROR_, "“" + tag + "” has no value. A semicolon may be missing or misplaced.");
			continue;
		}
		const auto &value = *pairs[i].value;
		if (!seen.insert(key).second) {
			add(Level::ERROR_, "“" + tag + "” is there twice.");
		}
		const auto allowed = VALUES.find(key);
		if (key == "pct" && value == "100") {
			add(Level::WARNING, "The 2026 standard removed “pct”, and 100 was the normal case anyway. Leave it out.");
		} else if (key == "pct") {
			add(Level::WARNING, "The 2026 standard removed “pct”, so the policy applies to all mail. Write t=y while you are testing.");
		} else if (key == "rf" || key == "ri") {
			add(Level::WARNING, "The 2026 standard removed “" + key + "”, so it has no effect.");
		} else if (allowed != VALUES.end()) {
			const auto &list = allowed->second;
			if (std::find(list.begin(), list.end(), lower(value)) == list.end()) {
				std::string together;
				for (const auto &one : list) {
					together += (together.empty() ? "" : " or ") + one;
				}
				add(Level::ERROR_, "“" + tag + "=" + value + "” is not allowed. It can be " + together + ".");
			}
		} else if (key == "fo") {
			const auto parts = split(value, ':');
			const auto good = [](const std::string &part) {
				const auto one = lower(strip(part));
				return one == "0" || one == "1" || one == "d" || one == "s";
			};
			if (!std::all_of(parts.begin(), parts.end(), good)) {
				add(Level::ERROR_, "“fo” can hold 0, 1, d and s, with colons between them.");
			}
		} else if (key == "rua" || key == "ruf") {
			for (const auto &part : split(value, ',')) {
				const auto uri = strip(part);
				auto domain = report_domain(uri);
				if (domain.empty()) {
					add(Level::ERROR_, "Write the address in “" + tag + "” as mailto:reports@example.com, not as “" + uri + "”.");
					continue;
				}
				domain.erase(domain.find_last_not_of('.') + 1);
				const auto base = begins(name, "_dmarc.") ? name.substr(7) : name;
				if (!zone.empty() && domain != zone && !ends_with(domain, "." + zone) && !ends_with(zone, "." + domain)) {
					add(Level::NOTE, "The reports go to another domain. It has to allow that with a TXT record “v=DMARC1;” at " + base +
					                     "._report._dmarc." + domain + ".");
				}
			}
		} else {
			add(Level::WARNING, "DMARC does not know “" + tag + "”, so receivers ignore it.");
		}
	}
	if (!seen.count("p")) {
		add(Level::WARNING, "There is no “p”, so receivers treat the policy as none.");
	}
	return out;
}

static std::optional<std::string> base64(std::string_view text) {
	std::string clean, out;
	for (const char c : text) {
		if (std::string_view(BLANK).find(c) == std::string_view::npos) {
			clean += c;
		}
	}
	size_t pad = 0;
	while (pad < 2 && !clean.empty() && clean.back() == '=') {
		clean.pop_back();
		pad++;
	}
	if ((clean.size() + pad) % 4) {
		return {};
	}
	static const std::string SIGNS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	unsigned bits = 0, have = 0;
	for (const char c : clean) {
		const auto value = SIGNS.find(c);
		if (value == std::string::npos) {
			return {};
		}
		bits = (bits << 6 | static_cast<unsigned>(value)) & 0xFFFF;
		have += 6;
		if (have >= 8) {
			have -= 8;
			out += static_cast<char>(bits >> have & 0xFF);
		}
	}
	return out;
}

// The length of an RSA key, from SubjectPublicKeyInfo or from the bare key. 0 if it is neither.
static size_t rsa_bits(const std::string &key) {
	const auto byte = [&](size_t i) { return static_cast<size_t>(static_cast<unsigned char>(key[i])); };
	size_t start = 0, end = 0;
	// Reads one DER element: where its content starts and ends
	const auto der = [&](size_t at) {
		if (at + 2 > key.size()) {
			return false;
		}
		size_t size = byte(at + 1);
		start = at + 2;
		if (size & 128) {
			const size_t count = size & 127;
			if (count > 4 || start + count > key.size()) {
				return false;
			}
			size = 0;
			for (size_t i = 0; i < count; i++) {
				size = size << 8 | byte(start + i);
			}
			start += count;
		}
		end = start + size;
		return true;
	};
	const auto is = [&](size_t at, size_t kind) { return at < key.size() && byte(at) == kind; };
	if (!der(0)) {
		return 0;
	}
	size_t at = start;
	if (is(at, 0x30)) {
		if (!der(at) || !is(end, 0x03) || !der(end) || !der(start + 1)) {
			return 0;
		}
		at = start;
	}
	if (!is(at, 0x02) || !der(at) || end > key.size()) {
		return 0;
	}
	while (start < end && !byte(start)) {
		start++;
	}
	size_t bits = (end - start) * 8;
	for (size_t top = 0x80; start < end && top && !(byte(start) & top); top >>= 1) {
		bits--;
	}
	return bits;
}

Faults dkim(const std::string &text) {
	Faults out;
	const auto add = [&](Level level, const std::string &message) { out.push_back({level, message}); };
	std::map<std::string, std::optional<std::string>> pairs;
	for (const auto &tag : tags(text)) {
		pairs[lower(tag.name)] = tag.value;
	}
	if (pairs.count("v") && pairs["v"] != "DKIM1") {
		add(Level::ERROR_, "“v” has to be DKIM1.");
	}
	if (!pairs.count("p") || !pairs["p"]) {
		add(Level::ERROR_, "The key is missing: a DKIM record needs “p”.");
		return out;
	}
	if (pairs["p"]->empty()) {
		add(Level::NOTE, "An empty “p” means that this key was withdrawn, and mail signed with it fails.");
		return out;
	}
	const auto key = base64(*pairs["p"]);
	if (!key) {
		add(Level::ERROR_, "The key in “p” is damaged. Copy it again, from its first to its last character.");
		return out;
	}
	const auto told = pairs.count("k") && pairs["k"] && !pairs["k"]->empty() ? *pairs["k"] : "rsa";
	const auto kind = lower(told);
	if (kind == "ed25519") {
		if (key->size() != 32) {
			add(Level::ERROR_, "An ed25519 key has 32 bytes, this one has " + std::to_string(key->size()) + ".");
		}
	} else if (kind == "rsa") {
		const auto bits = rsa_bits(*key);
		if (!bits) {
			add(Level::ERROR_, "The key in “p” is not complete. Copy it again, from its first to its last character.");
		} else if (bits < 1024) {
			add(Level::ERROR_, "A key of " + std::to_string(bits) + " bits is too short, and receivers ignore it. Make a new one with 2048.");
		} else if (bits < 2048) {
			add(Level::WARNING, "A key of " + std::to_string(bits) + " bits is weak today. Make a new one with 2048.");
		}
	} else {
		add(Level::ERROR_, "“k=" + told + "” is not a kind of DKIM key. It can be rsa or ed25519.");
	}
	return out;
}

} // namespace mail
