#include "test_settings.h"

#ifdef HAVE_TEST_INS

#include <stdint.h>

#include "os.h"
#include "io.h"

#include "globals.h"
#include "sw.h"

#define SETTING_ID_BLIND_SIGNING 0x00
#define SETTING_ID_AUTO_REVIEW   0x01

/* RAM only: a test session's choice, never persisted. */
static uint8_t g_auto_review = HS_AUTO_REVIEW_OFF;

uint8_t hs_test_auto_review(void) {
    return g_auto_review;
}

int handler_set_setting(uint8_t p1, uint8_t p2) {
    switch (p1) {
        case SETTING_ID_BLIND_SIGNING: {
            if (p2 > 0x01) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            uint8_t value = p2;
            nvm_write((void *) &N_storage.blind_signing_allowed, &value, 1);
            return io_send_sw(SWO_SUCCESS);
        }
        case SETTING_ID_AUTO_REVIEW:
            if (p2 > HS_AUTO_REVIEW_STATELESS) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            g_auto_review = p2;
            return io_send_sw(SWO_SUCCESS);
        default:
            return io_send_sw(SWO_INCORRECT_P1_P2);
    }
}

#endif  // HAVE_TEST_INS
