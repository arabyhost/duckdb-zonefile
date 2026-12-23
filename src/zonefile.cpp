// The two functions for DuckDB
#include "zone.hpp"

#include "duckdb_extension.h"

#include <initializer_list>
#include <iterator>

DUCKDB_EXTENSION_EXTERN

using std::string_view;

struct Type {
	duckdb_logical_type type;

	explicit Type(duckdb_type id) : type(duckdb_create_logical_type(id)) {
	}
	explicit Type(duckdb_logical_type made) : type(made) {
	}
	Type(const Type &) = delete;
	Type &operator=(const Type &) = delete;
	~Type() {
		duckdb_destroy_logical_type(&type);
	}
};

struct Column {
	duckdb_string_t *data;
	uint64_t *validity;

	Column(duckdb_data_chunk input, idx_t index) {
		const auto vector = duckdb_data_chunk_get_vector(input, index);
		data = static_cast<duckdb_string_t *>(duckdb_vector_get_data(vector));
		validity = duckdb_vector_get_validity(vector);
	}
	bool null(idx_t row) const {
		return !duckdb_validity_row_is_valid(validity, row);
	}
	string_view at(idx_t row) const {
		return {duckdb_string_t_data(&data[row]), duckdb_string_t_length(data[row])};
	}
};

static void put(duckdb_vector vector, idx_t row, string_view text) {
	duckdb_vector_assign_string_element_len(vector, row, text.data(), text.size());
}

static void put_null(duckdb_vector vector, idx_t row) {
	duckdb_vector_ensure_validity_writable(vector);
	duckdb_validity_set_row_invalid(duckdb_vector_get_validity(vector), row);
}

// The lines of growing places in a text
struct Lines {
	string_view text;
	size_t at = 0;
	int32_t line = 1;

	int32_t operator()(size_t place) {
		for (; at < place && at < text.size(); at++) {
			line += text[at] == '\n';
		}
		return line;
	}
};

// A row of either answer: where it stands, a number, and texts
struct Row {
	int32_t line;
	int64_t number;
	std::string texts[3];
};

static std::string with_dot(const std::string &name) {
	const std::string open = std::string(".") + zone::UNKNOWN;
	if (name == zone::UNKNOWN) {
		return name;
	}
	return zone::ends_with(name, open) ? name.substr(0, name.size() - open.size()) : name + ".";
}

static void Records(string_view text, string_view origin, std::vector<Row> &rows) {
	Lines line {text};
	for (const auto &record : zone::parse(text, origin).records) {
		rows.push_back({line(record.start), record.ttl, {with_dot(record.name), record.type, zone::shown(record)}});
	}
}

static void Problems(string_view text, string_view origin, std::vector<Row> &rows) {
	static const char *const LEVELS[] = {"error", "warning", "note"};
	Lines line {text};
	for (const auto &problem : zone::check(text, origin)) {
		rows.push_back({line(problem.start), 0, {LEVELS[static_cast<int>(problem.level)], problem.message, ""}});
	}
}

struct Field {
	const char *name;
	duckdb_type type;
};

static constexpr Field RECORD[] = {{"name", DUCKDB_TYPE_VARCHAR},
                                   {"ttl", DUCKDB_TYPE_BIGINT},
                                   {"type", DUCKDB_TYPE_VARCHAR},
                                   {"data", DUCKDB_TYPE_VARCHAR},
                                   {"line", DUCKDB_TYPE_INTEGER}};
static constexpr Field PROBLEM[] = {{"line", DUCKDB_TYPE_INTEGER}, {"level", DUCKDB_TYPE_VARCHAR}, {"message", DUCKDB_TYPE_VARCHAR}};

template <const Field *FIELDS, idx_t COUNT, void (*WORK)(string_view, string_view, std::vector<Row> &)>
static void Answer(duckdb_function_info, duckdb_data_chunk input, duckdb_vector output) {
	const bool with_origin = duckdb_data_chunk_get_column_count(input) > 1;
	const Column text(input, 0), origin(input, with_origin ? 1 : 0);
	auto *entries = static_cast<duckdb_list_entry *>(duckdb_vector_get_data(output));
	std::vector<Row> rows;
	for (idx_t row = 0; row < duckdb_data_chunk_get_size(input); row++) {
		const auto start = rows.size();
		if (text.null(row)) {
			put_null(output, row);
		} else {
			WORK(text.at(row), with_origin && !origin.null(row) ? origin.at(row) : string_view(), rows);
		}
		entries[row] = {start, rows.size() - start};
	}
	duckdb_list_vector_reserve(output, rows.size());
	duckdb_list_vector_set_size(output, rows.size());
	const auto structs = duckdb_list_vector_get_child(output);
	size_t texts = 0;
	for (idx_t field = 0; field < COUNT; field++) {
		const auto vector = duckdb_struct_vector_get_child(structs, field);
		auto *data = duckdb_vector_get_data(vector);
		for (idx_t i = 0; i < rows.size(); i++) {
			if (FIELDS[field].type == DUCKDB_TYPE_VARCHAR) {
				put(vector, i, rows[i].texts[texts]);
			} else if (FIELDS[field].type == DUCKDB_TYPE_INTEGER) {
				static_cast<int32_t *>(data)[i] = rows[i].line;
			} else if (rows[i].number >= 0) {
				static_cast<int64_t *>(data)[i] = rows[i].number;
			} else {
				put_null(vector, i);
			}
		}
		texts += FIELDS[field].type == DUCKDB_TYPE_VARCHAR;
	}
}

static bool add(duckdb_connection connection, const char *name, const Field *fields, idx_t count, duckdb_scalar_function_t work) {
	std::vector<duckdb_logical_type> types;
	std::vector<const char *> names;
	for (idx_t i = 0; i < count; i++) {
		types.push_back(duckdb_create_logical_type(fields[i].type));
		names.push_back(fields[i].name);
	}
	const Type text(DUCKDB_TYPE_VARCHAR), row(duckdb_create_struct_type(types.data(), names.data(), count)), list(duckdb_create_list_type(row.type));
	for (auto &type : types) {
		duckdb_destroy_logical_type(&type);
	}
	auto set = duckdb_create_scalar_function_set(name);
	bool good = true;
	for (const int texts : {1, 2}) {
		auto function = duckdb_create_scalar_function();
		duckdb_scalar_function_set_name(function, name);
		for (int i = 0; i < texts; i++) {
			duckdb_scalar_function_add_parameter(function, text.type);
		}
		duckdb_scalar_function_set_return_type(function, list.type);
		duckdb_scalar_function_set_function(function, work);
		// An origin that is NULL is one that nobody knows
		duckdb_scalar_function_set_special_handling(function);
		good = duckdb_add_scalar_function_to_set(set, function) == DuckDBSuccess && good;
		duckdb_destroy_scalar_function(&function);
	}
	good = good && duckdb_register_scalar_function_set(connection, set) == DuckDBSuccess;
	duckdb_destroy_scalar_function_set(&set);
	return good;
}

DUCKDB_EXTENSION_ENTRYPOINT(duckdb_connection connection, duckdb_extension_info, struct duckdb_extension_access *) {
	return add(connection, "zone_records", RECORD, std::size(RECORD), Answer<RECORD, std::size(RECORD), Records>) &&
	       add(connection, "zone_problems", PROBLEM, std::size(PROBLEM), Answer<PROBLEM, std::size(PROBLEM), Problems>);
}
