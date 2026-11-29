/* clean-room interface header for json_object - declarations only, rendered from the interface model */
#ifndef BTS_CR_JSON_OBJECT_H
#define BTS_CR_JSON_OBJECT_H

#include <stddef.h>
#include <stdint.h>
#ifndef __cplusplus
#include <stdbool.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define JSON_OBJECT_DEF_HASH_ENTRIES 16
#define JSON_C_TO_STRING_PLAIN 0
#define JSON_C_TO_STRING_SPACED 0x1
#define JSON_C_TO_STRING_PRETTY 0x2
#define JSON_C_TO_STRING_PRETTY_TAB 0x8
#define JSON_C_TO_STRING_NOZERO 0x4
#define JSON_C_TO_STRING_NOSLASHESCAPE 0x10
#define JSON_C_TO_STRING_COLOR 0x20
#define JSON_C_OBJECT_ADD_KEY_IS_NEW 0x2
#define JSON_C_OBJECT_ADD_CONSTANT_KEY 0x4
#define JSON_C_OBJECT_KEY_IS_CONSTANT 0x4
#define JSON_C_OPTION_GLOBAL 0x0
#define JSON_C_OPTION_THREAD 0x1

struct array_list;
struct printbuf;
struct json_object;
struct lh_entry;
struct lh_table;

struct array_list {
    void ** array;
    size_t length;
    size_t size;
    array_list_free_fn * free_fn;
};
typedef struct array_list array_list;
typedef int json_bool;
typedef struct json_object json_object;
enum json_type { json_type_null, json_type_boolean, json_type_double, json_type_int, json_type_object, json_type_array, json_type_string };
typedef enum json_type json_type;
typedef struct lh_table lh_table;
struct printbuf {
    char * buf;
    int bpos;
    int size;
};
typedef struct printbuf printbuf;
typedef void(json_object_delete_fn)(struct json_object** userdata;
typedef unsigned long(lh_hash_fn)(const void* k;
typedef int(json_c_shallow_copy_fn)(json_object***** dst;
typedef int(json_object_to_json_string_fn)(struct json_object** flags;
struct json_object {
    enum json_type o_type;
    uint32_t _ref_count;
    json_object_to_json_string_fn * _to_json_string;
    struct printbuf * _pb;
    json_object_delete_fn * _user_delete;
    void * _userdata;
};
struct lh_entry {
    const void * k;
    int k_is_constant;
    const void * v;
    struct lh_entry * next;
    struct lh_entry * prev;
};
struct lh_table {
    int size;
    int count;
    struct lh_entry * head;
    struct lh_entry * tail;
    struct lh_entry * table;
    lh_entry_free_fn * free_fn;
    lh_hash_fn * hash_fn;
    lh_equal_fn * equal_fn;
};

extern const char * json_hex_chars;

struct json_object * json_object_get(struct json_object *obj);
int json_object_put(struct json_object *obj);
int json_object_is_type(const struct json_object *obj, enum json_type type);
enum json_type json_object_get_type(const struct json_object *obj);
void * json_object_get_userdata(json_object *jso);
void json_object_set_userdata(json_object *jso, void *userdata, json_object_delete_fn *user_delete);
void json_object_set_serializer(json_object *jso, json_object_to_json_string_fn *to_string_func, void *userdata, json_object_delete_fn *user_delete);
const char * json_object_to_json_string_length(struct json_object *obj, int flags, size_t *length);
const char * json_object_to_json_string_ext(struct json_object *obj, int flags);
const char * json_object_to_json_string(struct json_object *obj);
struct json_object * json_object_new_object(void);
struct lh_table * json_object_get_object(const struct json_object *obj);
int json_object_object_add_ex(struct json_object *obj, const char *const key, struct json_object *const val, const unsigned opts);
int json_object_object_add(struct json_object *obj, const char *key, struct json_object *val);
int json_object_object_length(const struct json_object *obj);
size_t json_c_object_sizeof(void);
struct json_object * json_object_object_get(const struct json_object *obj, const char *key);
json_bool json_object_object_get_ex(const struct json_object *obj, const char *key, struct json_object **value);
void json_object_object_del(struct json_object *obj, const char *key);
struct json_object * json_object_new_boolean(json_bool b);
json_bool json_object_get_boolean(const struct json_object *obj);
int json_object_set_boolean(struct json_object *obj, json_bool new_value);
struct json_object * json_object_new_int(int32_t i);
int32_t json_object_get_int(const struct json_object *obj);
int json_object_set_int(struct json_object *obj, int new_value);
struct json_object * json_object_new_int64(int64_t i);
struct json_object * json_object_new_uint64(uint64_t i);
int64_t json_object_get_int64(const struct json_object *obj);
uint64_t json_object_get_uint64(const struct json_object *obj);
int json_object_set_int64(struct json_object *obj, int64_t new_value);
int json_object_set_uint64(struct json_object *obj, uint64_t new_value);
int json_object_int_inc(struct json_object *obj, int64_t val);
int json_c_set_serialization_double_format(const char *double_format, int global_or_thread);
int json_object_double_to_json_string(struct json_object *jso, struct printbuf *pb, int level, int flags);
struct json_object * json_object_new_double(double d);
struct json_object * json_object_new_double_s(double d, const char *ds);
int json_object_userdata_to_json_string(struct json_object *jso, struct printbuf *pb, int level, int flags);
void json_object_free_userdata(struct json_object *jso, void *userdata);
double json_object_get_double(const struct json_object *obj);
int json_object_set_double(struct json_object *obj, double new_value);
struct json_object * json_object_new_string(const char *s);
struct json_object * json_object_new_string_len(const char *s, const int len);
const char * json_object_get_string(struct json_object *obj);
int json_object_get_string_len(const struct json_object *obj);
int json_object_set_string(json_object *obj, const char *new_value);
int json_object_set_string_len(json_object *obj, const char *new_value, int len);
struct json_object * json_object_new_array(void);
struct json_object * json_object_new_array_ext(int initial_size);
struct array_list * json_object_get_array(const struct json_object *obj);
void json_object_array_sort(struct json_object *jso, int(*sort_fn)(const void *, const void *));
struct json_object * json_object_array_bsearch(const struct json_object *key, const struct json_object *jso, int(*sort_fn)(const void *, const void *));
size_t json_object_array_length(const struct json_object *obj);
int json_object_array_add(struct json_object *obj, struct json_object *val);
int json_object_array_insert_idx(struct json_object *obj, size_t idx, struct json_object *val);
int json_object_array_put_idx(struct json_object *obj, size_t idx, struct json_object *val);
int json_object_array_del_idx(struct json_object *obj, size_t idx, size_t count);
struct json_object * json_object_array_get_idx(const struct json_object *obj, size_t idx);
int json_object_array_shrink(struct json_object *jso, int empty_slots);
struct json_object * json_object_new_null(void);
int json_object_equal(struct json_object *obj1, struct json_object *obj2);
int json_c_shallow_copy_default(json_object *src, json_object *parent, const char *key, size_t index, json_object **dst);
int json_object_deep_copy(struct json_object *src, struct json_object **dst, json_c_shallow_copy_fn *shallow_copy);

#ifdef __cplusplus
}
#endif

#endif /* BTS_CR_JSON_OBJECT_H */
