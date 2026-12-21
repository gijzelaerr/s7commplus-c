/* Block properties and the XML reader, without the preset dictionaries: replies built as
 * s7commplus tests/test_block_properties.py builds them. integration/block_test.py compares
 * both with the Python client on many more, and on replies captured from a CPU 1512SP. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "s7commplus/block.h"
#include "s7commplus/client.h"
#include "xml.h"

static int failures = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                                   \
        }                                                                                 \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *out) {
    size_t size = strlen(hex) / 2;
    for (size_t index = 0; index < size; index++) {
        unsigned value;
        sscanf(hex + 2 * index, "%2x", &value);
        out[index] = (uint8_t)value;
    }
    return size;
}

/* DB40 (0x8A0E0028): name, number 40, language 5, load memory 5814, work memory 380, code
 * modified (ULInt VLQ), last loaded (Timestamp), unknown attribute 8201, title de-DE and
 * en-US, comment en-US, type info 0x92000028, then a nested object and a relation whose
 * target holds element tags. */
static const char FULL[] =
    "00" "a1" "8a0e0028" "940e" "00" "00"
    "a38169" "0015" "0c" "47545f41727261795f4f7074"
    "a39359" "00030028"
    "a3935b" "00030005"
    "a39316" "0004ad36"
    "a39313" "0004827c"
    "a39315" "00058cbbc2fb9ec78bb1e4"
    "a3bf03" "001018ee1a24ae389bc4"
    "a3c009" "001018ee1a24b4300000"
    "a3a13f" "4015" "8808" "05" "546974656c" "880a" "05" "5469746c65" "00"
    "a3a140" "4015" "880a" "07" "436f6d6d656e74" "00"
    "a3bd19" "0012" "92000028"
    "a1" "12345678" "01" "00" "00" "a39359" "00030063" "a2"
    "a4" "01" "a2a3a100"
    "a2" "00000000";

static void test_full_reply(void) {
    uint8_t reply[512];
    size_t size = from_hex(FULL, reply);
    s7commplus_block_properties p;
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e0028u, &p) == S7COMMPLUS_OK);
    CHECK(p.name != NULL && strcmp(p.name, "GT_Array_Opt") == 0);
    CHECK(p.has_number && p.number == 40);
    CHECK(p.has_language && p.language == 5 && strcmp(s7commplus_block_language_name(5), "DB") == 0);
    CHECK(p.has_load_memory && p.load_memory == 5814 && p.has_work_memory && p.work_memory == 380);
    CHECK(p.has_block_modified && p.block_modified_ns == 1796399362453385700ull);
    CHECK(!p.has_interface_modified && !p.has_data_modified);
    CHECK(p.has_last_loaded && p.last_loaded_ns == 0x18ee1a24ae389bc4ull);
    CHECK(p.title_count == 2 && strcmp(p.titles[0].language, "de-DE") == 0 && strcmp(p.titles[0].text, "Titel") == 0);
    CHECK(p.title_count == 2 && strcmp(p.titles[1].language, "en-US") == 0 && strcmp(p.titles[1].text, "Title") == 0);
    CHECK(p.comment_count == 1 && strcmp(p.comments[0].text, "Comment") == 0);
    CHECK(p.author == NULL && p.version == NULL); /* no IdentES */
    CHECK(p.block_type != NULL && strcmp(p.block_type, "DB") == 0);
    CHECK(p.db_kind == S7COMMPLUS_DB_KIND_GLOBAL && p.has_type_info_rid && p.type_info_rid == 0x92000028u);
    CHECK(p.datablock_type == NULL && p.db_type_name == NULL && !p.has_db_type_number);
    s7commplus_block_properties_free(&p);

    /* Another object is not this one; a reply cut short inside the object is malformed, but
     * one cut inside the nested object's header hides the rest, as in the reference (bytes
     * 144 to 155 except 151). */
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e0001u, &p) == S7COMMPLUS_ERR_MALFORMED);
    CHECK(size == 170);
    for (size_t cut = 0; cut < size - 5; cut++) {
        if (cut >= 144 && cut <= 155 && cut != 151) continue;
        if (s7commplus_parse_block_properties(reply, cut, 0x8a0e0028u, &p) != S7COMMPLUS_ERR_MALFORMED) {
            fprintf(stderr, "cut at %zu decoded\n", cut);
            failures++;
            s7commplus_block_properties_free(&p);
        }
    }
}

static void test_partial_and_kinds(void) {
    uint8_t reply[128];
    /* An attribute the codec cannot read (a Variant) hides the rest: partial, not an error. */
    size_t size = from_hex("00a18a0e0028940e0000a3935900030028a38f4e001601a3935b00030005a2", reply);
    s7commplus_block_properties p;
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e0028u, &p) == S7COMMPLUS_OK);
    CHECK(p.has_number && !p.has_language && p.db_kind == S7COMMPLUS_DB_KIND_UNKNOWN);
    s7commplus_block_properties_free(&p);
    /* An FB (ClassId 2578) has no data block kind; a type info 0x9300xxxx makes an instance DB. */
    size = from_hex("00a18a12003c94120000a3bd1900129300003ca2", reply);
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a12003cu, &p) == S7COMMPLUS_OK);
    CHECK(strcmp(p.block_type, "FB") == 0 && p.db_kind == S7COMMPLUS_DB_KIND_NONE && p.has_type_info_rid);
    s7commplus_block_properties_free(&p);
    size = from_hex("00a18a0e003c940e0000a3bd1900129300003ca2", reply);
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e003cu, &p) == S7COMMPLUS_OK);
    CHECK(p.db_kind == S7COMMPLUS_DB_KIND_INSTANCE && strcmp(s7commplus_db_kind_name(p.db_kind), "instance") == 0);
    s7commplus_block_properties_free(&p);
    CHECK(strcmp(s7commplus_language_tag(3082), "es-ES") == 0 && s7commplus_language_tag(1) == NULL);

    /* The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600 (VLQ a378), type info
     * 0x02040035 (lab, 2026-12-17); an F-runtime instance DB has type info 0x0205xxxx. */
    size = from_hex("00a18a0e014da3780000a3bd19001202040035a2", reply);
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e014du, &p) == S7COMMPLUS_OK);
    CHECK(p.block_type != NULL && strcmp(p.block_type, "DB") == 0 && p.db_kind == S7COMMPLUS_DB_KIND_TECHNOLOGY_OBJECT &&
          strcmp(s7commplus_db_kind_name(p.db_kind), "technology_object") == 0);
    s7commplus_block_properties_free(&p);
    size = from_hex("00a18a0e7530940e0000a3bd19001202050087a2", reply);
    CHECK(s7commplus_parse_block_properties(reply, size, 0x8a0e7530u, &p) == S7COMMPLUS_OK);
    CHECK(p.db_kind == S7COMMPLUS_DB_KIND_INSTANCE);
    s7commplus_block_properties_free(&p);
    s7commplus_program_object axis = {0};
    axis.rid = 0x8a0e014du;
    axis.class_id = 4600u;
    CHECK(s7commplus_program_object_is_datablock(&axis) && s7commplus_program_object_number(&axis) == 333);
    axis.rid = 0x02040035u;
    CHECK(!s7commplus_program_object_is_datablock(&axis));
}

static void test_xml(void) {
    static const char DOCUMENT[] =
        "<?xml version='1.0' encoding='utf-8'?>\r\n<!-- c --><IdentES version=\"1.0\">"
        "<HeaderData Author=\"A &amp; B\" Version='0.1' x:y='1' xmlns:x='urn:x'/>"
        "text<![CDATA[<raw>]]>&#x41;<DatablockType type=\"SharedDB\"\n/>tail</IdentES>\n";
    s7cp_xml_node *root;
    CHECK(s7cp_xml_parse(DOCUMENT, strlen(DOCUMENT), &root) == S7COMMPLUS_OK);
    const s7cp_xml_node *header = s7cp_xml_find(root, "HeaderData");
    CHECK(header != NULL && strcmp(s7cp_xml_attr_value(header, "Author"), "A & B") == 0);
    CHECK(header != NULL && strcmp(s7cp_xml_attr_value(header, "Version"), "0.1") == 0);
    CHECK(header != NULL && s7cp_xml_attr_value(header, "y") == NULL && header->tail != NULL &&
          strcmp(header->tail, "text<raw>A") == 0);
    const s7cp_xml_node *datablock = s7cp_xml_find(root, "DatablockType");
    CHECK(datablock != NULL && strcmp(datablock->tail, "tail") == 0);
    CHECK(s7cp_xml_find(root, "IdentES") == NULL); /* below the root only, as .//IdentES */
    s7cp_xml_free(root);

    static const char *const BROKEN[] = {
        "", "<a>", "<a></b>", "<a b='1' b='2'/>", "<a>&nope;</a>", "<a/><b/>", "<a>]]></a>", "<a><!-- -- --></a>",
        "<x:a/>", "<a b=1/>", "<a>\x01</a>", " <?xml version='1.0'?><a/>", "<?xml version='2.0'?><a/>", "<a>&#0;</a>",
    };
    for (size_t i = 0; i < sizeof BROKEN / sizeof BROKEN[0]; i++) {
        if (s7cp_xml_parse(BROKEN[i], strlen(BROKEN[i]), &root) != S7COMMPLUS_ERR_MALFORMED) {
            fprintf(stderr, "accepted %s\n", BROKEN[i]);
            failures++;
            s7cp_xml_free(root);
        }
    }
}

int main(void) {
    test_full_reply();
    test_partial_and_kinds();
    test_xml();
    if (failures != 0) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    puts("block: ok");
    return 0;
}
