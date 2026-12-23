// Turns the text of a zone file (RFC 1035, section 5) into records. Nothing of DuckDB in here.
#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace zone {

struct Token {
	std::string text; // as it is written, without the quotation marks
	size_t start = 0;
	size_t end = 0;
	bool quoted = false;
};

enum class Level { ERROR_, WARNING, NOTE };

struct Problem {
	size_t start;
	size_t end;
	Level level;
	std::string message;
};

struct Record {
	std::string name; // in small letters, without the dot at the end
	std::string origin; // what a name without a dot belongs to at this place in the file
	std::string owner_origin; // the same for the place where the name stands
	std::string type;
	std::string dns_class;
	int64_t ttl = -1; // -1 when the file does not say it
	std::vector<Token> data;
	Token owner, kind;
	size_t start = 0, end = 0;
	std::string comment;
	size_t comment_start = 0, comment_end = 0;
};

// Stands for the name of the zone when the text does not say it.
constexpr const char *UNKNOWN = "@";

struct Zone {
	std::vector<Record> records;
	std::vector<Problem> problems;
	std::string origin;
};

Zone parse(std::string_view text, std::string_view origin);
// Every problem, in the order of the text
std::vector<Problem> check(std::string_view text, std::string_view origin);

// The data of a record: names in full with the dot at the end, the pieces of a TXT record joined
std::string shown(const Record &record);

// For the parts of this code
std::string lower(std::string_view text);
std::string upper(std::string_view text);
bool all_digits(std::string_view text);
std::string unescape(std::string_view text);
std::string absolute(std::string_view name, const std::string &origin);
bool ends_with(std::string_view text, std::string_view end);
std::string txt(const Record &record);
// Where the name stands in the data of a record of this type, -1 when there is none
int target_place(std::string_view type);

} // namespace zone
