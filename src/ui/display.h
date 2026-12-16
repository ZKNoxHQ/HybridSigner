#pragma once

#include <stdbool.h>  // bool

// The ZKNOX icon set (icons/app_zknox_*, glyphs/app_zknox_*), shared with the
// other ZKNOX device apps. On Nano the SDK turns the app icon into a glyph
// (C_app_zknox_14px) and generates its reversed home version
// (glyphs/home_zknox_14px.gif, ICON_HOME_NANO in the Makefile).
#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_APP         C_app_zknox_14px
#define ICON_APP_HOME    C_home_zknox_14px
#define ICON_APP_WARNING C_icon_warning
#elif defined(TARGET_STAX) || defined(TARGET_FLEX)
#define ICON_APP         C_app_zknox_64px
#define ICON_APP_HOME    ICON_APP
#define ICON_APP_WARNING C_Warning_64px
#elif defined(TARGET_APEX_P)
#define ICON_APP         C_app_zknox_48px
#define ICON_APP_HOME    ICON_APP
#define ICON_APP_WARNING LARGE_WARNING_ICON
#endif

/**
 * Callback to reuse action with approve/reject in step FLOW.
 */
/** Signature review (hash, hybrid hash, UserOp) of G_context; answers through hs_review_choice. */
int ui_review_sign(void);

/** Approval of a stateful key creation (G_context.keygen). */
int ui_review_keygen(void);

/** Address verification of G_context.raw_public_key. */
int ui_review_address(void);

/** Spinner while the device computes; ui_idle() goes back home. */
void ui_busy(const char *text);
void ui_idle(void);
