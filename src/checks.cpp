// What will not work, or not as it was meant.
#include "address.hpp"
#include "mail.hpp"
#include "zone.hpp"

#include <algorithm>
#include <iterator>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace zone {

using std::string;
using std::string_view;
using Found = std::vector<Problem>;

struct Kind {
	string type;
	std::vector<const Record *> records;
};

struct Name {
	string name;
	std::vector<Kind> kinds;

	const Kind *find(string_view type) const {
		for (const auto &kind : kinds) {
			if (kind.type == type) {
				return &kind;
			}
		}
		return nullptr;
	}
};

// Every name with its records, in the order of the text
struct Names {
	std::vector<Name> list;
	std::unordered_map<string, size_t> places;

	void add(const Record &record) {
		const auto place = places.emplace(record.name, list.size());
		if (place.second) {
			list.push_back({record.name, {}});
		}
		auto &kinds = list[place.first->second].kinds;
		auto kind = std::find_if(kinds.begin(), kinds.end(), [&](const Kind &one) { return one.type == record.type; });
		if (kind == kinds.end()) {
			kind = kinds.insert(kinds.end(), Kind {record.type, {}});
		}
		kind->records.push_back(&record);
	}
	const Name *find(const string &name) const {
		const auto place = places.find(name);
		return place == places.end() ? nullptr : &list[place->second];
	}
};

template <class... TYPES>
static bool one_of(string_view text, TYPES... types) {
	return ((text == types) || ...);
}

static void add(Found &found, size_t start, size_t end, string message, Level level = Level::ERROR_) {
	found.push_back({start, end, level, std::move(message)});
}

static void add(Found &found, const Token &where, string message, Level level = Level::ERROR_) {
	add(found, where.start, where.end, std::move(message), level);
}

static void add(Found &found, const Record &where, string message, Level level = Level::ERROR_) {
	add(found, where.start, where.end, std::move(message), level);
}

static bool inside(const string &name, const string &zone) {
	return name == zone || ends_with(name, "." + zone);
}

static int64_t number(string_view text, int64_t most) {
	if (!all_digits(text)) {
		return -1;
	}
	int64_t value = 0;
	for (const char c : text) {
		value = std::min(value * 10 + (c - '0'), most + 1);
	}
	return value > most ? -1 : value;
}

// Faults that a name can have anywhere. True when it is good enough to go on.
static bool good_name(const Token &token, const string &origin, Found &found, bool target) {
	const string_view text = token.text;
	const auto letters = std::find_if_not(text.begin(), text.end(), [](char c) { return (c | 0x20) >= 'a' && (c | 0x20) <= 'z'; });
	const auto word = static_cast<size_t>(letters - text.begin());
	if ((word > 0 && text.substr(word, 3) == "://") || (target && text.find('/') != string_view::npos)) {
		add(found, token, "DNS holds names, not web addresses. Leave out “http://” and everything after the name.");
		return false;
	}
	if (std::any_of(text.begin(), text.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; })) {
		add(found, token, "DNS holds ASCII only. Write the name in its xn-- form.");
		return false;
	}
	const auto full = absolute(text, origin);
	size_t label = 0, longest = 0;
	for (const char c : full) {
		label = c == '.' ? 0 : label + 1;
		longest = std::max(longest, label);
	}
	if (full.size() > 253 || longest > 63) {
		add(found, token, "The name is too long: 63 characters between two dots, 253 together.");
		return false;
	}
	return true;
}

// The dot at the end that is so easy to forget. True when it seems to be missing.
static bool dot_missing(const Token &token, const string &origin, Found &found, bool target) {
	static const std::unordered_set<string> ENDINGS = {
	    "com", "net", "org", "info", "biz", "io", "co", "dev", "app", "cloud", "online", "store", "shop", "site", "tech", "xyz",
	    "me",  "tv",  "ae",  "au",   "bh",  "br", "ca", "ch",  "cn",  "de",    "dz",     "eg",    "es",   "eu",   "fr",   "in",
	    "iq",  "it",  "jo",  "jp",   "kw",  "lb", "ly", "ma",  "nl",  "om",    "pl",     "ps",    "qa",   "ru",   "sa",   "sd",
	    "se",  "sy",  "tn",  "tr",   "uk",  "us", "ye"};
	if (token.quoted || ends_with(token.text, ".") || token.text.find('.') == string::npos) {
		return false;
	}
	const auto low = lower(token.text);
	const bool known = origin != UNKNOWN;
	if (known && inside(low, origin)) {
		add(found, token, "The dot at the end is missing, so DNS reads " + low + "." + origin + ".");
		return true;
	}
	if (target && ENDINGS.count(low.substr(low.rfind('.') + 1))) {
		add(found, token,
		    "Without a dot at the end DNS takes this for a name inside the zone" + (known ? " and reads " + low + "." + origin : "") + ".",
		    Level::WARNING);
		return true;
	}
	return false;
}

// Whether a comment goes on like a text that a semicolon has cut: "; p=none"
static bool cut_text(string_view comment) {
	size_t at = 1;
	const auto blanks = [&] { at = std::min(comment.find_first_not_of(" \t\r\f\v", at), comment.size()); };
	blanks();
	const size_t start = at;
	while (at < comment.size() && (static_cast<unsigned char>(comment[at]) >= 0x80 || comment[at] == '_' || comment[at] == '-' ||
	                               (comment[at] >= '0' && comment[at] <= '9') ||
	                               ((comment[at] | 0x20) >= 'a' && (comment[at] | 0x20) <= 'z'))) {
		at++;
	}
	const bool word = at > start;
	blanks();
	return word && at < comment.size() && comment[at] == '=';
}

static bool good_text(const Record &record, Found &found) {
	const auto &data = record.data;
	const bool loose = std::any_of(data.begin(), data.end(), [](const Token &token) { return !token.quoted; });
	if (loose && !record.comment.empty() && cut_text(record.comment)) {
		add(found, record.comment_start, record.comment_end,
		    "Without quotation marks a semicolon starts a comment. DNS sees nothing after “" + data.back().text + "”.");
		return false;
	}
	if (loose && data.size() > 1) {
		add(found, data.front().start, data.back().end,
		    "The text needs quotation marks. Without them DNS joins the words without the spaces.");
		return false;
	}
	for (const auto &token : data) {
		const auto size = unescape(token.text).size();
		if (size > 255) {
			add(found, token, "One quoted text can hold 255 bytes and this has " + std::to_string(size) + ". Split it into several.");
			return false;
		}
	}
	return true;
}

static bool service_name(const string &name) {
	// (*|_service)._protocol
	size_t at = 1;
	if (name[0] == '_') {
		at = std::min(name.find('.'), name.size());
	} else if (name[0] != '*') {
		return false;
	}
	return (name[0] == '*' || at > 1) && name.compare(at, 2, "._") == 0 && at + 2 < name.size() && name[at + 2] != '.';
}

// The values that a record of this type needs
static void check_shape(const Record &record, Found &found) {
	const auto &data = record.data;
	const auto &type = record.type;
	const auto &first = data[0];
	if (type == "A" || type == "AAAA") {
		const int wanted = type == "A" ? 4 : 6;
		if (data.size() > 1) {
			add(found, data[1], "One record holds one address. Give each its own line.");
		}
		bool own = false;
		const int version = address::version(first.text, &own);
		if (!version) {
			const bool letters = std::any_of(first.text.begin(), first.text.end(), [](char c) { return (c | 0x20) >= 'a' && (c | 0x20) <= 'z'; });
			add(found, first,
			    "“" + first.text + "” is not an IPv" + std::to_string(wanted) + " address." +
			        (letters && first.text.find(':') == string::npos ? " A name belongs in a CNAME record." : ""));
		} else if (version != wanted) {
			add(found, first, "An IPv" + std::to_string(version) + " address belongs in " + (version == 4 ? "an A" : "an AAAA") + " record.");
		} else if (own) {
			add(found, first, "This address works only inside your own network.", Level::NOTE);
		}
	} else if (type == "MX") {
		if (!all_digits(first.text)) {
			add(found, first, "An MX record begins with a number, like “10 mail.example.com.”");
		} else if (data.size() < 2) {
			add(found, first, "The name of the mail server is missing.");
		}
	} else if (type == "SRV") {
		const auto port = [](const Token &token) { return number(token.text, 65535) >= 0; };
		if (data.size() != 4 || !std::all_of(data.begin(), data.begin() + 3, port)) {
			add(found, first.start, data.back().end, "An SRV record has a priority, a weight, a port and a name.");
		} else if (!service_name(record.name)) {
			add(found, record.owner, "The name of an SRV record begins with the service and the protocol, like _sip._tcp.", Level::WARNING);
		}
	} else if (type == "CAA") {
		if (data.size() != 3 || number(first.text, 255) < 0) {
			add(found, first.start, data.back().end, "A CAA record looks like 0 issue \"letsencrypt.org\".");
		} else if (!one_of(lower(data[1].text), "issue", "issuewild", "issuemail", "issuevmc", "iodef", "contactemail", "contactphone")) {
			add(found, data[1], "“" + data[1].text + "” is not a CAA tag. The usual ones are issue, issuewild and iodef.", Level::WARNING);
		}
	} else if (type == "SOA") {
		if (data.size() != 7) {
			add(found, record.kind, "An SOA record has 7 values, this one has " + std::to_string(data.size()) + ".");
		} else if (data[1].text.find('@') != string::npos) {
			add(found, data[1], "Write the address with a dot instead of the @, like admin.example.com.");
		}
	} else if (type == "SPF") {
		add(found, record.kind, "Nobody reads the record type SPF any more. Use TXT.");
	}
}

// The name that a record points to
static void check_target(const Record &record, const string &zone, const Names &names, bool complete, Found &found) {
	const auto &type = record.type;
	const int place = target_place(type);
	if (place < 0 || one_of(type, "AFSDB", "KX", "HTTPS", "SVCB") || record.data.size() <= static_cast<size_t>(place)) {
		return;
	}
	const auto &token = record.data[static_cast<size_t>(place)];
	if (token.text == ".") {
		return;
	}
	string bare = token.text;
	bare.erase(0, bare.find_first_not_of("[]"));
	bare.erase(bare.find_last_not_of("[]") + 1);
	if (address::version(bare)) {
		const bool an = string_view("MNAS").find(type[0]) != string_view::npos;
		add(found, token, (an ? "An " : "A ") + type + " record points to a name, not to an address.");
		return;
	}
	if (!good_name(token, record.origin, found, true) || dot_missing(token, record.origin, found, true)) {
		return;
	}
	const auto full = absolute(token.text, record.origin);
	if (type == "CNAME" && full == record.name) {
		add(found, token, "The name points to itself.");
		return;
	}
	const auto *here = names.find(full);
	if (one_of(type, "MX", "NS") && here && here->find("CNAME")) {
		add(found, token, full + " has a CNAME. The name in an " + type + " record needs its own A or AAAA record.");
	}
	if (!complete || zone == UNKNOWN || !inside(full, zone)) {
		return;
	}
	bool star = false;
	for (auto name = full; name != zone;) {
		const auto *set = names.find(name);
		if (set && set->find("NS")) { // that part of the zone lives elsewhere
			return;
		}
		name.erase(0, name.find('.') + 1);
		star = star || names.find("*." + name);
	}
	if (here) {
		const auto has_address = [](const Kind &kind) { return one_of(kind.type, "A", "AAAA", "CNAME", "ALIAS", "ANAME"); };
		if (one_of(type, "MX", "NS", "SRV") && std::none_of(here->kinds.begin(), here->kinds.end(), has_address)) {
			add(found, token, full + " has no address in this zone.", Level::WARNING);
		}
		return;
	}
	const auto below = [&](const Name &name) { return ends_with(name.name, "." + full); };
	if (!star && !(type == "PTR" && std::any_of(names.list.begin(), names.list.end(), below))) {
		add(found, token, full + " is not in this zone.", Level::WARNING);
	}
}

static void check_mail(const string &name, const std::vector<const Record *> &records, const string &zone,
                       const mail::Others &spf_records, Found &found) {
	const string start = "_dmarc.";
	const bool policy = name.compare(0, start.size(), start) == 0;
	std::vector<string> texts;
	int spf = 0, dmarc = 0;
	for (const auto *record : records) {
		texts.push_back(txt(*record));
		if (mail::is_spf(texts.back()) && ++spf > 1) {
			add(found, *record, "There may be only one SPF record for a name. With two, receivers use neither.");
		}
	}
	for (size_t i = 0; i < records.size(); i++) {
		if (!mail::is_dmarc(texts[i])) {
			continue;
		}
		if (!policy) {
			add(found, records[i]->owner, "Receivers look for DMARC at _dmarc." + name + ", not here.");
		} else if (++dmarc > 1) {
			add(found, *records[i], "There may be only one DMARC record for a name. With two, receivers use neither.");
		}
	}
	for (size_t i = 0; i < records.size(); i++) {
		const auto &text = texts[i];
		mail::Faults faults;
		if (policy) {
			faults = mail::dmarc(text, name, zone == UNKNOWN ? "" : zone);
		} else if ((name + ".").find("._domainkey.") != string::npos) {
			faults = mail::dkim(text);
		} else if (mail::is_spf(text)) {
			faults = mail::spf(text, name, spf_records);
		} else if (mail::almost_spf(text)) {
			faults = {{Level::ERROR_, "After v=spf1 comes a space, so receivers do not take this for an SPF record."}};
		}
		for (auto &fault : faults) {
			add(found, records[i]->data.front().start, records[i]->data.back().end, std::move(fault.message), fault.level);
		}
	}
}

// Whether two records say the same
static string value(const Record &record) {
	string out;
	for (const auto &token : record.data) {
		const auto text = token.quoted || record.type == "TXT" ? token.text : lower(token.text);
		out += std::to_string(text.size()) + ":" + text;
	}
	return out;
}

static void check_set(const Name &name, const Kind &kind, Found &found) {
	std::set<string> seen;
	const auto &records = kind.records;
	const Record *other_time = nullptr;
	std::set<int64_t> times;
	for (const auto *record : records) {
		if (!seen.insert(value(*record)).second && !one_of(kind.type, "CNAME", "SOA")) {
			add(found, *record, "The same record is there twice.", Level::WARNING);
		}
		if (record->ttl >= 0) {
			times.insert(record->ttl);
		}
		if (!other_time && record->ttl != records[0]->ttl) {
			other_time = record;
		}
	}
	if (times.size() > 1 && !one_of(kind.type, "RRSIG", "SOA")) {
		add(found, *other_time,
		    "The " + kind.type + " records of " + name.name + " have different lifetimes (TTL). DNS allows only one for all of them.",
		    Level::WARNING);
	}
}

static void check_cname(const Name &name, const Kind &cname, const string &zone, bool complete, Found &found) {
	for (size_t i = 1; i < cname.records.size(); i++) {
		add(found, *cname.records[i], "A name can have only one CNAME.");
	}
	string others;
	for (const auto &kind : name.kinds) {
		if (!one_of(kind.type, "CNAME", "RRSIG", "NSEC", "NSEC3", "SIG", "KEY")) {
			others += (others.empty() ? "" : ", ") + kind.type;
		}
	}
	const auto &where = cname.records[0]->kind;
	if (name.name == zone && complete) {
		add(found, where,
		    "The zone's own name cannot be a CNAME, because it has SOA and NS records. Use an A record, or the ALIAS type if your provider has it.");
	} else if (!others.empty()) {
		add(found, where, "A name with a CNAME can have no other record, and this one also has " + others + ".");
	}
}

static void check_soa(const Name &name, const Kind &soa, Found &found) {
	const auto words = [](const Record &record) {
		std::vector<string> out;
		for (const auto &token : record.data) {
			out.push_back(lower(token.text));
		}
		return out;
	};
	const auto first = words(*soa.records[0]);
	for (size_t i = 1; i < soa.records.size(); i++) {
		if (words(*soa.records[i]) != first) { // a zone transfer begins and ends with the same one
			add(found, soa.records[i]->kind, "A zone has only one SOA record.");
		}
	}
	const auto *servers = name.find("NS");
	if (!servers) {
		add(found, soa.records[0]->kind, "There is no NS record for " + name.name + ", so the zone does not load.");
	} else if (servers->records.size() == 1) {
		add(found, servers->records[0]->kind, "One name server is not enough: when it is down, the domain is down.", Level::WARNING);
	}
}

std::vector<Problem> check(string_view text, string_view origin) {
	auto zone = parse(text, origin);
	auto found = std::move(zone.problems);
	const auto &base = zone.origin;
	Names names;
	mail::Others spf_records;
	std::unordered_set<const Record *> good;
	std::vector<const Record *> records;
	bool complete = false;
	for (const auto &record : zone.records) {
		if (record.data.empty()) {
			continue;
		}
		records.push_back(&record);
		names.add(record);
		complete = complete || record.type == "SOA";
		if (record.type == "TXT" && good_text(record, found)) {
			good.insert(&record);
			const auto whole = txt(record);
			if (mail::is_spf(whole)) {
				spf_records[record.name] = whole;
			}
		}
	}
	for (const auto *record : records) {
		if (good_name(record->owner, record->owner_origin, found, false)) {
			dot_missing(record->owner, record->owner_origin, found, false);
		}
		check_shape(*record, found);
		check_target(*record, base, names, complete, found);
	}
	for (const auto &name : names.list) {
		if (const auto *cname = name.find("CNAME")) {
			check_cname(name, *cname, base, complete, found);
		}
		for (const auto &kind : name.kinds) {
			check_set(name, kind, found);
		}
		if (const auto *soa = name.find("SOA")) {
			check_soa(name, *soa, found);
		}
		if (const auto *mx = name.find("MX")) {
			const auto none = std::find_if(mx->records.begin(), mx->records.end(),
			                               [](const Record *one) { return one->data.size() > 1 && one->data[1].text == "."; });
			if (none != mx->records.end() && mx->records.size() > 1) {
				add(found, (*none)->data[1], "“MX 0 .” says that this name takes no mail, so no other MX can stand beside it.");
			}
		}
		if (const auto *texts = name.find("TXT")) {
			std::vector<const Record *> whole;
			std::copy_if(texts->records.begin(), texts->records.end(), std::back_inserter(whole),
			             [&](const Record *one) { return good.count(one) > 0; });
			check_mail(name.name, whole, base, spf_records, found);
		}
	}
	std::stable_sort(found.begin(), found.end(), [](const Problem &a, const Problem &b) {
		return a.start != b.start ? a.start < b.start : a.end < b.end;
	});
	return found;
}

} // namespace zone
