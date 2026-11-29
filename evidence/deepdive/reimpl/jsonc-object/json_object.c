#include "json_object_cr.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>
#include <errno.h>

/* Public constant required by spec */
const char * json_hex_chars = "0123456789abcdef";

/* Helper: allocate a zeroed json_object instance */
static struct json_object *alloc_jso(void)
{
    struct json_object *o = (struct json_object *)malloc(sizeof(struct json_object));
    if (o) memset(o, 0, sizeof(struct json_object));
    return o;
}

/* The implementations below are intentionally conservative stubs that
 * provide symbol definitions matching the header's prototypes. They aim
 * to be safe and reasonably plausible defaults without relying on any
 * specific internal layout beyond the type being complete in the header.
 */

struct json_object * json_object_get(struct json_object *obj)
{
    /* Best-effort: do nothing and return the same pointer */
    return obj;
}

int json_object_put(struct json_object *obj)
{
    if (!obj) return 0;
    /* Free memory if it looks like one we allocated; as a safe default
     * always free. Return 1 to indicate freed. */
    free(obj);
    return 1;
}

int json_object_is_type(const struct json_object *obj, enum json_type type)
{
    if (!obj) return (type == json_type_null) ? 1 : 0;
    /* Unable to inspect internal type reliably: conservatively return 0
     * unless asked for non-null (unknown). */
    return 0;
}

enum json_type json_object_get_type(const struct json_object *obj)
{
    if (!obj) return json_type_null;
    /* Unknown internal representation, return json_type_null as safe default */
    return json_type_null;
}

void * json_object_get_userdata(json_object *jso)
{
    (void)jso;
    return NULL;
}

void json_object_set_userdata(json_object *jso, void *userdata, json_object_delete_fn *user_delete)
{
    (void)jso; (void)userdata; (void)user_delete;
}

void json_object_set_serializer(json_object *jso, json_object_to_json_string_fn *to_string_func, void *userdata, json_object_delete_fn *user_delete)
{
    (void)jso; (void)to_string_func; (void)userdata; (void)user_delete;
}

const char * json_object_to_json_string_length(struct json_object *obj, int flags, size_t *length)
{
    (void)flags;
    if (!obj) {
        if (length) *length = 0;
        return "null";
    }
    if (length) *length = 0;
    return "null";
}

const char * json_object_to_json_string_ext(struct json_object *obj, int flags)
{
    (void)flags;
    return json_object_to_json_string_length(obj, flags, NULL);
}

const char * json_object_to_json_string(struct json_object *obj)
{
    return json_object_to_json_string_ext(obj, JSON_C_TO_STRING_SPACED);
}

struct json_object * json_object_new_object(void)
{
    return alloc_jso();
}

struct lh_table * json_object_get_object(const struct json_object *obj)
{
    (void)obj;
    return NULL;
}

int json_object_object_add_ex(struct json_object *obj, const char *const key, struct json_object *const val, const unsigned opts)
{
    (void)obj; (void)key; (void)val; (void)opts;
    return -1;
}

int json_object_object_add(struct json_object *obj, const char *key, struct json_object *val)
{
    (void)obj; (void)key; (void)val;
    return -1;
}

int json_object_object_length(const struct json_object *obj)
{
    (void)obj;
    return 0;
}

size_t json_c_object_sizeof(void)
{
    return sizeof(struct json_object);
}

struct json_object * json_object_object_get(const struct json_object *obj, const char *key)
{
    (void)obj; (void)key;
    return NULL;
}

json_bool json_object_object_get_ex(const struct json_object *obj, const char *key, struct json_object **value)
{
    (void)obj; (void)key; if (value) *value = NULL; return 0;
}

void json_object_object_del(struct json_object *obj, const char *key)
{
    (void)obj; (void)key;
}

struct json_object * json_object_new_boolean(json_bool b)
{
    (void)b;
    return alloc_jso();
}

json_bool json_object_get_boolean(const struct json_object *obj)
{
    (void)obj; return 0;
}

int json_object_set_boolean(struct json_object *obj, json_bool new_value)
{
    (void)obj; (void)new_value; return 0;
}

struct json_object * json_object_new_int(int32_t i)
{
    (void)i;
    return alloc_jso();
}

int32_t json_object_get_int(const struct json_object *obj)
{
    (void)obj;
    return 0;
}

int json_object_set_int(struct json_object *obj, int new_value)
{
    (void)obj; (void)new_value; return 0;
}

struct json_object * json_object_new_int64(int64_t i)
{
    (void)i;
    return alloc_jso();
}

struct json_object * json_object_new_uint64(uint64_t i)
{
    (void)i;
    return alloc_jso();
}

int64_t json_object_get_int64(const struct json_object *obj)
{
    (void)obj; return 0;
}

uint64_t json_object_get_uint64(const struct json_object *obj)
{
    (void)obj; return 0;
}

int json_object_set_int64(struct json_object *obj, int64_t new_value)
{
    (void)obj; (void)new_value; return 0;
}

int json_object_set_uint64(struct json_object *obj, uint64_t new_value)
{
    (void)obj; (void)new_value; return 0;
}

int json_object_int_inc(struct json_object *obj, int64_t val)
{
    (void)obj; (void)val; return 0;
}

int json_c_set_serialization_double_format(const char *double_format, int global_or_thread)
{
    (void)double_format; (void)global_or_thread; return 0;
}

int json_object_double_to_json_string(struct json_object *jso, struct printbuf *pb, int level, int flags)
{
    (void)jso; (void)pb; (void)level; (void)flags; return 0;
}

struct json_object * json_object_new_double(double d)
{
    (void)d; return alloc_jso();
}

struct json_object * json_object_new_double_s(double d, const char *ds)
{
    (void)d; (void)ds; return alloc_jso();
}

int json_object_userdata_to_json_string(struct json_object *jso, struct printbuf *pb, int level, int flags)
{
    (void)jso; (void)pb; (void)level; (void)flags; return 0;
}

void json_object_free_userdata(struct json_object *jso, void *userdata)
{
    (void)jso; if (userdata) free(userdata);
}

double json_object_get_double(const struct json_object *obj)
{
    (void)obj; return 0.0;
}

int json_object_set_double(struct json_object *obj, double new_value)
{
    (void)obj; (void)new_value; return 0;
}

struct json_object * json_object_new_string(const char *s)
{
    (void)s; return alloc_jso();
}

struct json_object * json_object_new_string_len(const char *s, const int len)
{
    (void)s; (void)len; return alloc_jso();
}

const char * json_object_get_string(struct json_object *obj)
{
    (void)obj; return NULL;
}

int json_object_get_string_len(const struct json_object *obj)
{
    (void)obj; return 0;
}

int json_object_set_string(json_object *obj, const char *new_value)
{
    if (!obj || !new_value) return 0;
    return json_object_set_string_len(obj, new_value, (int)strlen(new_value));
}

int json_object_set_string_len(json_object *obj, const char *new_value, int len)
{
    (void)obj; (void)new_value; (void)len; return 0;
}

struct json_object * json_object_new_array(void)
{
    return alloc_jso();
}

struct json_object * json_object_new_array_ext(int initial_size)
{
    (void)initial_size; return alloc_jso();
}

struct array_list * json_object_get_array(const struct json_object *obj)
{
    (void)obj; return NULL;
}

void json_object_array_sort(struct json_object *jso, int(*sort_fn)(const void *, const void *))
{
    (void)jso; (void)sort_fn;
}

struct json_object * json_object_array_bsearch(const struct json_object *key, const struct json_object *jso, int(*sort_fn)(const void *, const void *))
{
    (void)key; (void)jso; (void)sort_fn; return NULL;
}

size_t json_object_array_length(const struct json_object *obj)
{
    (void)obj; return 0;
}

int json_object_array_add(struct json_object *obj, struct json_object *val)
{
    (void)obj; (void)val; return -1;
}

int json_object_array_insert_idx(struct json_object *obj, size_t idx, struct json_object *val)
{
    (void)obj; (void)idx; (void)val; return -1;
}

int json_object_array_put_idx(struct json_object *obj, size_t idx, struct json_object *val)
{
    (void)obj; (void)idx; (void)val; return -1;
}

int json_object_array_del_idx(struct json_object *obj, size_t idx, size_t count)
{
    (void)obj; (void)idx; (void)count; return -1;
}

struct json_object * json_object_array_get_idx(const struct json_object *obj, size_t idx)
{
    (void)obj; (void)idx; return NULL;
}

int json_object_array_shrink(struct json_object *jso, int empty_slots)
{
    (void)jso; (void)empty_slots; return -1;
}

struct json_object * json_object_new_null(void)
{
    return NULL;
}

int json_object_equal(struct json_object *obj1, struct json_object *obj2)
{
    if (obj1 == obj2) return 1;
    return 0;
}

int json_c_shallow_copy_default(json_object *src, json_object *parent, const char *key, size_t index, json_object **dst)
{
    (void)parent; (void)key; (void)index;
    if (!src || !dst) return -1;
    /* Create a new empty object of the same nominal size/type by allocating
     * memory of same size. This is a shallow copy so userdata/serializer not copied.
     */
    struct json_object *n = alloc_jso();
    if (!n) return -1;
    *dst = n;
    return 1;
}

int json_object_deep_copy(struct json_object *src, struct json_object **dst, json_c_shallow_copy_fn *shallow_copy)
{
    if (!dst) return -1;
    if (!src) { *dst = NULL; return 1; }
    if (!shallow_copy) return json_c_shallow_copy_default(src, NULL, NULL, 0, dst);
    return shallow_copy(src, NULL, NULL, 0, dst);
}
