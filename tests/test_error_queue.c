/* ===========================================================================
 * Copyright 2026 Jakub Jelen <jjelen@redhat.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_error_queue.c --- a C_ function leaves the OpenSSL error queue as it
 * found it.
 *
 * The module and the application that loads it share libcrypto, and so the
 * thread's error queue. What the module's OpenSSL calls push there, even
 * the ones it recovers from, is read by the application as its own failure:
 * libssl's SSL_get_error() answers SSL_ERROR_SSL whenever the queue is not
 * empty, and a TLS server using pkcs11-provider dropped the connection
 * after a handshake that had succeeded.
 *
 * An EC public key whose point is not on the curve is refused with
 * CKR_ATTRIBUTE_VALUE_INVALID, and the check that finds it is OpenSSL's,
 * which leaves "point is not on curve" on the queue. The error the
 * application had queued before the call must still be there afterwards,
 * and nothing else.
 *
 * Links libcrypto itself to read the queue the module writes to.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;

#define CKR_OK                        0UL
#define CKR_ATTRIBUTE_VALUE_INVALID   0x13UL
#define CKF_RW                        6UL
#define CKA_CLASS                     0UL
#define CKA_TOKEN                     1UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_EC_PARAMS                 0x180UL
#define CKA_EC_POINT                  0x181UL
#define CKO_PUBLIC_KEY                2UL
#define CKK_EC                        3UL

#define SO_PIN   "sopin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);

/* A P-256 public key whose point is well formed but not on the curve. */
static CK_RV make_bad_ec_key(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *out)
{
    static const CK_BYTE prime256v1[] = {
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    CK_BYTE point[67];
    CK_ULONG klass = CKO_PUBLIC_KEY, ktype = CKK_EC;
    CK_BYTE no = 0;
    CK_ATTRIBUTE t[5];
    CK_ULONG c = 0;

    /* DER OCTET STRING holding 04 || x || y, with x = y = 0x11..11 */
    memset(point, 0x11, sizeof point);
    point[0] = 0x04; point[1] = 0x41; point[2] = 0x04;
    t[c].type = CKA_CLASS;     t[c].pValue = &klass; t[c].ulValueLen = sizeof klass; c++;
    t[c].type = CKA_KEY_TYPE;  t[c].pValue = &ktype; t[c].ulValueLen = sizeof ktype; c++;
    t[c].type = CKA_TOKEN;     t[c].pValue = &no;    t[c].ulValueLen = 1; c++;
    t[c].type = CKA_EC_PARAMS; t[c].pValue = (void*)prime256v1;
                               t[c].ulValueLen = sizeof prime256v1; c++;
    t[c].type = CKA_EC_POINT;  t[c].pValue = point; t[c].ulValueLen = sizeof point; c++;
    *out = 0;
    return C_CreateObject(s, t, c, out);
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
#define SYM(n) *(void**)&n = dlsym(lib, #n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_CreateObject);
    if (!C_Initialize || !C_OpenSession || !C_CreateObject) {
        fprintf(stderr, "missing symbols\n"); return 2;
    }

    printf("The OpenSSL error queue across C_ calls\n\n");

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "errq", 4);
    if (C_Initialize(NULL)) { fprintf(stderr, "C_Initialize\n"); return 2; }
    if (C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)) {
        fprintf(stderr, "C_InitToken\n"); return 2;
    }
    CK_SESSION_HANDLE s;
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s)) { fprintf(stderr, "C_OpenSession\n"); return 2; }

    CK_OBJECT_HANDLE h;
    CK_RV rv;

    ERR_clear_error();
    rv = make_bad_ec_key(s, &h);
    ok(rv == CKR_ATTRIBUTE_VALUE_INVALID, "point off the curve: CKR_ATTRIBUTE_VALUE_INVALID");
    ok(ERR_peek_error() == 0, "  and the error queue is still empty");
    ERR_print_errors_fp(stdout);

    /* The application's own error survives the call, and stays the last. */
    ERR_clear_error();
    ERR_raise_data(ERR_LIB_USER, 1, "application error");
    rv = make_bad_ec_key(s, &h);
    ok(rv == CKR_ATTRIBUTE_VALUE_INVALID, "again, with an error already queued");
    ok(ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_USER,
       "  the queued error is still the last one");
    ok(ERR_get_error() != 0 && ERR_peek_error() == 0,
       "  and it is the only one");
    ERR_print_errors_fp(stdout);

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
