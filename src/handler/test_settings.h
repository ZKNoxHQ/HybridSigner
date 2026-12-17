#pragma once

#include <stdint.h>

/* Auto review modes (SET_SETTING 01, test builds). Known to every build so the
 * review code reads the same; without HAVE_TEST_INS the mode is always OFF. */
#define HS_AUTO_REVIEW_OFF       0x00
#define HS_AUTO_REVIEW_APPROVE   0x01
#define HS_AUTO_REVIEW_REJECT    0x02
#define HS_AUTO_REVIEW_STATELESS 0x03

#ifdef HAVE_TEST_INS

/**
 * SET_SETTING (INS 0x0D) — test-only write access to the app settings.
 *
 * Exists so the functional tests can put the device in a known state without
 * driving the Settings UI or the review screens, which differ per device.
 * Compiled out of production builds along with the other test-only
 * instructions; see HAVE_TEST_INS in the Makefile.
 *
 *   P1 = setting id   0x00 = blind signing (NVM)
 *                     0x01 = auto review (RAM, off again when the app restarts)
 *   P2 = value        blind signing: 0x00 = off, 0x01 = on
 *                     auto review:   0x00 = off, reviews are shown on screen
 *                                    0x01 = approve every review
 *                                    0x02 = reject every review
 *                                    0x03 = approve, and answer "Stateless only"
 *                                           to the SHRINCS one-time-signature choice
 *   Lc = 0
 *
 * Unknown P1 or a P2 out of range returns SWO_INCORRECT_P1_P2.
 *
 * With auto review on, ui_review_sign / ui_review_keygen / ui_review_address
 * answer the APDU at once (9000 or 6985) exactly as the user's choice would,
 * and nothing is drawn: the device tests run unattended on a test build.
 *
 * The user-facing path (Settings switch with its confirmation screen) is a
 * separate code path in src/ui/menu_nbgl.c and is covered by its own test; this
 * instruction deliberately bypasses it.
 */
int handler_set_setting(uint8_t p1, uint8_t p2);

/** Current auto review mode (HS_AUTO_REVIEW_*). */
uint8_t hs_test_auto_review(void);

#else

/* Production builds: no auto review, the review screens are always shown. */
#define hs_test_auto_review() (HS_AUTO_REVIEW_OFF)

#endif  // HAVE_TEST_INS
