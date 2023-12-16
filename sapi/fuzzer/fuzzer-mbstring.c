/*
   +----------------------------------------------------------------------+
   | Copyright (c) The PHP Group                                          |
   +----------------------------------------------------------------------+
   | This source file is subject to version 3.01 of the PHP license,      |
   | that is bundled with this package in the file LICENSE, and is        |
   | available through the world-wide-web at the following url:           |
   | https://www.php.net/license/3_01.txt                                 |
   | If you did not receive a copy of the PHP license and are unable to   |
   | obtain it through the world-wide-web, please send a note to          |
   | license@php.net so we can mail you a copy immediately.               |
   +----------------------------------------------------------------------+
   | Authors: Stanislav Malyshev <stas@php.net>                           |
   +----------------------------------------------------------------------+
 */

#include "zend.h"
#include "fuzzer.h"
#include "fuzzer-sapi.h"
#include "ext/mbstring/mbstring.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_cjk.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_htmlent.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_ucs4.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_utf7.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_utf7imap.h"
#include "ext/mbstring/libmbfl/filters/mbfilter_utf16.h"
#include "ext/mbstring/libmbfl/mbfl/mbfilter_wchar.h"

static bool mb_check_str_encoding(zend_string *str, const mbfl_encoding *encoding)
{
	return php_mb_check_encoding(ZSTR_VAL(str), ZSTR_LEN(str), encoding);
}

void dump_c_str(const char *str, size_t length)
{
	for (unsigned int i = 0; i < length; i++) {
		unsigned char c = str[i];
		if (c == '\\')
			printf("\\x5C");
		else if (c == '"')
			printf("\\x22");
		else if (c >= 0x21 && c <= 0x7E)
			printf("%c", c);
		else
			printf("\\x%.02x", c);
	}
	fflush(stdout);
}

void php_var_dump(zval *struc, int level);

void call_cut_func(const char *func_name, const char *String, size_t StringLen, int CutStart, int CutLen, const mbfl_encoding *Encoding, zval *ret)
{
	zval args[4];
	ZVAL_STRINGL(&args[0], String, StringLen);
	ZVAL_LONG(&args[1], CutStart);
	ZVAL_LONG(&args[2], CutLen);
	ZVAL_STRING(&args[3], Encoding->name);

	zval func;
	ZVAL_STRING(&func, func_name);
	ZVAL_UNDEF(ret);

	printf("%s(\"", func_name);
	dump_c_str(String, StringLen);
	printf("\", %d, %d, \"%s\")\n", CutStart, CutLen, Encoding->name);

	call_user_function(CG(function_table), NULL, &func, ret, 4, args);

	php_var_dump(ret, 0);

	zval_ptr_dtor(&func);
	for (int i = 0; i < 4; i++) {
		zval_ptr_dtor(&args[i]);
	}
}

bool mb_check_str_encoding(zend_string *str, const mbfl_encoding *encoding);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	const mbfl_encoding *Encoding = &mbfl_encoding_gb18030;

	if (Size < 4) {
		return 0;
	}

	int CutStart = (*((int8_t*)Data) * 256) + *((uint8_t*)(Data + 1));
	Data += 2;
	Size -= 2;
	int CutLen = (*((int8_t*)Data) * 256) + *((uint8_t*)(Data + 1));
	Data += 2;
	Size -= 2;

	const char* String = (const char*)Data;
	size_t StringLen = Size;

	zend_string *tempstr = zend_string_init(String, StringLen, 0);
	if (!mb_check_str_encoding(tempstr, Encoding)) {
		zend_string_release(tempstr);
		return 0;
	}
	zend_string_release(tempstr);

	if (fuzzer_request_startup() == FAILURE) {
		return 0;
	}

	zval result1;
	call_cut_func("mb_strcut", String, StringLen, CutStart, CutLen, Encoding, &result1);
	zval result2;
	call_cut_func("mb_strcut_OLD", String, StringLen, CutStart, CutLen, Encoding, &result2);

	ZEND_ASSERT(Z_TYPE_P(&result1) == IS_STRING);
	ZEND_ASSERT(Z_TYPE_P(&result2) == IS_STRING);

	zend_string *s1 = zval_get_string(&result1);
	zend_string *s2 = zval_get_string(&result2);

	/*
	printf("mb_strcut: ");
	dump_c_str(ZSTR_VAL(s1), ZSTR_LEN(s1));
	printf("\n");
	printf("mb_strcut_OLD: ");
	dump_c_str(ZSTR_VAL(s2), ZSTR_LEN(s2));
	printf("\n");
	*/

	ZEND_ASSERT(zend_string_equals(s1, s2));

	zend_string_release(s1);
	zend_string_release(s2);
	zval_ptr_dtor(&result1);
	zval_ptr_dtor(&result2);

	fuzzer_request_shutdown();
	return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	fuzzer_init_php(NULL);
	return 0;
}
