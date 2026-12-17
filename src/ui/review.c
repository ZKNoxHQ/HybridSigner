/* Review screens, one generic flow for every signer. What the user sees is
 * built from G_context, the state RUN computes from: signer(s), path, the
 * stateful counter of the approved leaf, and the full hash (or the decoded
 * UserOp). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"
#include "io.h"
#include "format.h"
#include "bip32.h"
#include "cx.h"

#include "display.h"
#include "menu.h"
#include "globals.h"
#include "sw.h"
#include "common.h"
#include "get_public_key.h"
#include "hybrid_sign_userop.h"
#include "test_settings.h"

#define UINT256_DEC_DIGITS 78
#define ADDRESS_HEX_LEN    (2 + 20 * 2 + 1)

/* Static: NBGL keeps the pointers for the whole flow. */
static struct {
    char signer[48];
    char path[MAX_BIP32_PATH * 11 + 1];
    char pq_path[MAX_BIP32_PATH * 11 + 1];
    char hash[2 * 32 + 1];
    char counter[48];
    char chain[UINT256_DEC_DIGITS + 1];
    char sender[ADDRESS_HEX_LEN];
    char token[ADDRESS_HEX_LEN];
    char to[ADDRESS_HEX_LEN];
    char value[UINT256_DEC_DIGITS + 1];
    char title[40];
    char finish[48];
    nbgl_contentTagValue_t pairs[11];
    nbgl_contentTagValueList_t list;
} g_ui;

static bool uint256_be_to_dec(const uint8_t be[32], char *out, size_t out_len) {
    uint8_t n[32];
    char rev[UINT256_DEC_DIGITS];
    size_t pos = 0;
    bool nonzero;

    memmove(n, be, sizeof(n));
    do {
        uint32_t rem = 0;
        nonzero = false;
        for (size_t i = 0; i < sizeof(n); i++) {
            uint32_t cur = (rem << 8) | n[i];
            n[i] = (uint8_t) (cur / 10);
            rem = cur % 10;
            nonzero |= (n[i] != 0);
        }
        rev[pos++] = (char) ('0' + rem);
    } while (nonzero && pos < sizeof(rev));

    if (nonzero || pos + 1 > out_len) {
        return false;
    }
    for (size_t i = 0; i < pos; i++) {
        out[i] = rev[pos - 1 - i];
    }
    out[pos] = '\0';
    return true;
}

static bool addr_hex(const uint8_t a[20], char *out, size_t out_len) {
    if (out_len < ADDRESS_HEX_LEN) return false;
    out[0] = '0';
    out[1] = 'x';
    return format_hex(a, 20, out + 2, out_len - 2) != -1;
}

static bool path_str(char *out, size_t out_len) {
    out[0] = 'm';
    out[1] = '/';
    return bip32_path_format(G_context.path.path, G_context.path.len, out + 2, out_len - 2);
}

/* The PQ derivations (SLIP-10, ed25519 mode) harden every component: this is
 * the path the PQ key really comes from. Sets *differs when it is not the
 * path as sent. */
static bool pq_path_str(char *out, size_t out_len, bool *differs) {
    uint32_t hp[MAX_BIP32_PATH];
    bool d = false;
    if (G_context.path.len > MAX_BIP32_PATH) return false;
    for (size_t i = 0; i < G_context.path.len; i++) {
        hp[i] = G_context.path.path[i] | 0x80000000u;
        d |= hp[i] != G_context.path.path[i];
    }
    if (differs != NULL) *differs = d;
    out[0] = 'm';
    out[1] = '/';
    return bip32_path_format(hp, G_context.path.len, out + 2, out_len - 2);
}

static void add(size_t *n, const char *item, const char *value) {
    g_ui.pairs[*n].item = item;
    g_ui.pairs[*n].value = value;
    (*n)++;
}

static void reset_ui(void) {
    explicit_bzero(&g_ui, sizeof(g_ui));
}

/* Test builds with auto review on (SET_SETTING 01): the answer the user would
 * give, taken without drawing anything. *approved is set; returns false when
 * the review must be shown. Production builds: always false. */
static bool auto_review(bool *approved) {
    uint8_t mode = hs_test_auto_review();
    if (mode == HS_AUTO_REVIEW_OFF) return false;
    *approved = mode != HS_AUTO_REVIEW_REJECT;
    return true;
}

/* ---------------------------------------------------------------- signature */

static void sign_choice(bool approved) {
    hs_review_choice(approved);
    nbgl_useCaseReviewStatus(approved ? STATUS_TYPE_TRANSACTION_SIGNED
                                      : STATUS_TYPE_TRANSACTION_REJECTED,
                             ui_menu_main);
}

static int refuse(void) {
    hs_context_reset();
    userop_reset();
    reset_ui();
    return io_send_sw(SWO_INCORRECT_DATA);
}

int ui_review_sign(void) {
    const hs_ec_signer_t *ec = G_context.ec;
    const hs_pq_signer_t *pq = G_context.pq;
    bool ok = true, blind = true;
    size_t n = 0;

    reset_ui();
    if (G_context.state != STATE_REVIEW || (ec == NULL && pq == NULL)) return refuse();

    if (ec != NULL && pq != NULL) {
        snprintf(g_ui.signer, sizeof(g_ui.signer), "%s + %s", HS_NAME(ec), HS_NAME(pq));
    } else {
        snprintf(g_ui.signer, sizeof(g_ui.signer), "%s", ec != NULL ? HS_NAME(ec) : HS_NAME(pq));
    }
    add(&n, "Signer", g_ui.signer);
    bool pq_derived = pq != NULL && !(pq->flags & HS_F_DEVICE_KEY);
    if (ec != NULL) {
        ok &= path_str(g_ui.path, sizeof(g_ui.path));
        add(&n, "Path", g_ui.path);
        if (pq_derived) {
            bool differs = false;
            ok &= pq_path_str(g_ui.pq_path, sizeof(g_ui.pq_path), &differs);
            if (differs) add(&n, "PQ path", g_ui.pq_path);
        }
    } else if (pq_derived) {
        ok &= pq_path_str(g_ui.path, sizeof(g_ui.path), NULL);
        add(&n, "Path", g_ui.path);
    }
    if (pq != NULL && (pq->flags & HS_F_DEVICE_KEY)) {
        add(&n, ec != NULL ? "PQ key" : "Key", "Device key");
    }

    if (pq != NULL && (pq->flags & HS_F_STATEFUL)) {
        // the leaf RUN will spend, checked again there
        if (G_context.ticket.stateless) {
            snprintf(g_ui.counter, sizeof(g_ui.counter), "Stateless");
        } else {
            uint32_t left = G_context.ticket.capacity - G_context.ticket.index - 1;
            snprintf(g_ui.counter,
                     sizeof(g_ui.counter),
                     "%u of %u (%u left)",
                     (unsigned) (G_context.ticket.index + 1),
                     (unsigned) G_context.ticket.capacity,
                     (unsigned) left);
        }
        add(&n, "One-time sig", g_ui.counter);
    }

    if (G_context.req_type == REQ_USEROP) {
        userop_call_kind_t kind = userop_get_call_kind();
        ok &= uint256_be_to_dec(userop_get_chain_id(), g_ui.chain, sizeof(g_ui.chain));
        add(&n, "Chain ID", g_ui.chain);
        ok &= addr_hex(userop_get_sender(), g_ui.sender, sizeof(g_ui.sender));
        add(&n, "Sender", g_ui.sender);
        if (kind == USEROP_CALL_NATIVE) {
            ok &= addr_hex(userop_get_call_to(), g_ui.to, sizeof(g_ui.to));
            add(&n, "To", g_ui.to);
            ok &= uint256_be_to_dec(userop_get_call_value(), g_ui.value, sizeof(g_ui.value));
            add(&n, "Value (wei)", g_ui.value);
            blind = false;
        } else if (kind == USEROP_CALL_ERC20) {
            // no token metadata on the device: contract and raw amount
            ok &= addr_hex(userop_get_call_token(), g_ui.token, sizeof(g_ui.token));
            add(&n, "Token", g_ui.token);
            ok &= addr_hex(userop_get_call_to(), g_ui.to, sizeof(g_ui.to));
            add(&n, "To", g_ui.to);
            ok &= uint256_be_to_dec(userop_get_call_value(), g_ui.value, sizeof(g_ui.value));
            add(&n, "Amount (base units)", g_ui.value);
            blind = false;
        } else {
            ok &= format_hex(G_context.hash, 32, g_ui.hash, sizeof(g_ui.hash)) != -1;
            add(&n, "UserOp hash", g_ui.hash);
        }
        snprintf(g_ui.title, sizeof(g_ui.title), "Review UserOp");
    } else {
        ok &= format_hex(G_context.hash, 32, g_ui.hash, sizeof(g_ui.hash)) != -1;
        add(&n, "Hash", g_ui.hash);
        snprintf(g_ui.title, sizeof(g_ui.title), "Review signature");
    }
    if (!ok) return refuse();

    g_ui.list.pairs = g_ui.pairs;
    g_ui.list.nbPairs = (uint8_t) n;
    g_ui.list.nbMaxLinesForValue = 0;
    g_ui.list.wrapping = true;
#ifdef SCREEN_SIZE_WALLET
    snprintf(g_ui.finish, sizeof(g_ui.finish), "Sign with\n%s?", g_ui.signer);
    const char *finish = g_ui.finish;
#else
    const char *finish = NULL;
#endif
    bool approved;
    if (auto_review(&approved)) {
        // test builds only: answered as the user would, nothing drawn
        hs_review_choice(approved);
        reset_ui();
        return 0;
    }
    if (blind) {
        nbgl_useCaseReviewBlindSigning(TYPE_TRANSACTION, &g_ui.list, &ICON_APP, g_ui.title, NULL,
                                       finish, NULL, sign_choice);
    } else {
        nbgl_useCaseReview(TYPE_TRANSACTION, &g_ui.list, &ICON_APP, g_ui.title, NULL, finish,
                           sign_choice);
    }
    return 0;
}

/* ------------------------------------------------------------------ keygen */

static void keygen_finish(bool approved) {
    hs_review_choice(approved);
    if (approved) {
        nbgl_useCaseStatus("Key approved", true, ui_menu_main);
    } else {
        nbgl_useCaseStatus("Key creation\ncancelled", false, ui_menu_main);
    }
}

/* "Stateless only": the slot is created without one-time signatures. */
static void make_stateless_only(void) {
    hs_keygen_req_t *r = &G_context.keygen;
    r->start = 0xFFFFFFFFu;
    if (r->params_len >= 6) memset(r->params + 2, 0xFF, 4);
}

/* confirm = "Stateless only", the safe answer and the prominent button */
static void stateful_choice(bool stateless_only) {
    if (G_context.state != STATE_REVIEW) return;
    if (stateless_only) make_stateless_only();
    keygen_finish(true);
}

/* The one-time-signature question is asked for a derived stateful key the host
 * wants to start below its capacity. */
static bool asks_stateful_choice(void) {
    const hs_keygen_req_t *r = &G_context.keygen;
    const hs_pq_signer_t *pq = G_context.pq;
    return pq != NULL && !(pq->flags & HS_F_DEVICE_KEY) && r->start < r->capacity;
}

static void keygen_choice(bool approved) {
    // A derived stateful key may have signed before (another device, a lost
    // storage): one-time signatures only when the user says it is brand-new,
    // not because the host asked for a start counter.
    if (approved && G_context.state == STATE_REVIEW && asks_stateful_choice()) {
        const hs_keygen_req_t *r = &G_context.keygen;
        snprintf(g_ui.finish,
                 sizeof(g_ui.finish),
                 "Allow one-time sigs from #%u?",
                 (unsigned) (r->start + 1));
        nbgl_useCaseChoice(&ICON_APP,
                           g_ui.finish,
                           "Only if this key never signed at or after that index, on any device",
                           "Stateless only",
                           "Allow, key is new",
                           stateful_choice);
        return;
    }
    keygen_finish(approved);
}

int ui_review_keygen(void) {
    const hs_pq_signer_t *pq = G_context.pq;
    const hs_keygen_req_t *r = &G_context.keygen;
    size_t n = 0;

    reset_ui();
    if (G_context.state != STATE_REVIEW || pq == NULL) return refuse();
    snprintf(g_ui.signer, sizeof(g_ui.signer), "%s", HS_NAME(pq));
    add(&n, "Signer", g_ui.signer);
    if (pq->flags & HS_F_DEVICE_KEY) {
        add(&n, "Key", "New random device key");
    } else {
        if (!pq_path_str(g_ui.path, sizeof(g_ui.path), NULL)) return refuse();
        add(&n, "Path", g_ui.path);
    }
    if (r->start == 0xFFFFFFFFu || r->start >= r->capacity) {
        snprintf(g_ui.counter, sizeof(g_ui.counter), "None (stateless only)");
    } else {
        snprintf(g_ui.counter,
                 sizeof(g_ui.counter),
                 "%u to %u",
                 (unsigned) (r->start + 1),
                 (unsigned) r->capacity);
    }
    add(&n, "One-time sigs", g_ui.counter);
    if (r->replace) {
        add(&n, "Replaces", "the current key and its counter");
    }
    g_ui.list.pairs = g_ui.pairs;
    g_ui.list.nbPairs = (uint8_t) n;
    g_ui.list.wrapping = true;
    snprintf(g_ui.title, sizeof(g_ui.title), "Create %s key", HS_NAME(pq));
    bool approved;
    if (auto_review(&approved)) {
        // test builds only: "Create key?" then the one-time-signature choice,
        // answered as the user would, nothing drawn
        if (approved && asks_stateful_choice() &&
            hs_test_auto_review() == HS_AUTO_REVIEW_STATELESS) {
            make_stateless_only();
        }
        hs_review_choice(approved);
        reset_ui();
        return 0;
    }
    // the one rule of a stateful key: never sign twice with a leaf
    nbgl_useCaseReview(TYPE_OPERATION,
                       &g_ui.list,
                       &ICON_APP,
                       g_ui.title,
                       "Only if this key never signed\nbefore the first index",
                       "Create key?",
                       keygen_choice);
    return 0;
}

/* ----------------------------------------------------------------- address */

static void address_choice(bool approved) {
    if (G_context.state == STATE_REVIEW && G_context.req_type == REQ_ADDRESS) {
        if (approved) {
            hs_send_pubkey();
        } else {
            io_send_sw(SWO_CONDITIONS_NOT_SATISFIED);
        }
    }
    hs_context_reset();
    nbgl_useCaseReviewStatus(approved ? STATUS_TYPE_ADDRESS_VERIFIED : STATUS_TYPE_ADDRESS_REJECTED,
                             ui_menu_main);
}

int ui_review_address(void) {
    uint8_t h[32];
    reset_ui();
    if (G_context.state != STATE_REVIEW || G_context.ec == NULL) return refuse();
    if (G_context.ec->id == HS_EC_SECP256K1) {
        // Ethereum address: keccak256(X || Y)[12:]
        if (cx_keccak_256_hash(G_context.raw_public_key + 1, 64, h) != CX_OK ||
            !addr_hex(h + 12, g_ui.to, sizeof(g_ui.to))) {
            return refuse();
        }
        snprintf(g_ui.title, sizeof(g_ui.title), "Verify address");
    } else {
        return refuse();
    }
    bool approved;
    if (auto_review(&approved)) {
        // test builds only: answered as the user would, nothing drawn
        int ret = approved ? hs_send_pubkey() : io_send_sw(SWO_CONDITIONS_NOT_SATISFIED);
        hs_context_reset();
        reset_ui();
        return ret;
    }
    nbgl_useCaseAddressReview(g_ui.to, NULL, &ICON_APP, g_ui.title, NULL, address_choice);
    return 0;
}

/* -------------------------------------------------------------------- busy */

void ui_busy(const char *text) {
    nbgl_useCaseSpinner(text);
}

void ui_idle(void) {
    ui_menu_main();
}
