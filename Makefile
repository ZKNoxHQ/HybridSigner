# ****************************************************************************
#    ZKNOX
#    (c) 2026.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
# ****************************************************************************

ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

########################################
#        Mandatory configuration       #
########################################
# Application name
APPNAME = "HybridSigner"

# Application version
APPVERSION_M = 0
APPVERSION_N = 1
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

# Application source files
APP_SOURCE_PATH += src

# Application icons following guidelines:
# https://developers.ledger.com/docs/embedded-app/design-requirements/#device-icon
ICON_NANOX = icons/app_zknox_14px.gif
ICON_NANOSP = icons/app_zknox_14px.gif
ICON_STAX = icons/app_zknox_32px.gif
ICON_FLEX = icons/app_zknox_40px.gif
ICON_APEX_P = icons/app_zknox_32px_apex.png

ifeq ($(TARGET_NAME),$(filter $(TARGET_NAME),TARGET_NANOX TARGET_NANOS2))
    # With the Nano NBGL Design, the Home Screen icon is the reverse of the App icon:
    # It should be on white background, with rounded corners.
    # This definition allows SDK Makefiles to automatically generate it based on the App icon.
    # Please note that the icon is dynamically generated, and declared in the .gitignore to avoid storing it.
    ICON_HOME_NANO = glyphs/home_zknox_14px.gif
endif

# Application allowed derivation curves.
# Possibles curves are: secp256k1, secp256r1, ed25519 and bls12381g1
# If your app needs it, you can specify multiple curves by using:
# `CURVE_APP_LOAD_PARAMS = <curve1> <curve2>`
# secp256k1: the classical signer (ECDSA). ed25519: the SLIP-0010 mode that
# derives the seeds of every post-quantum signer (src/signers/derive.c); it is
# not used for on-curve signing. A new classical curve goes here too.
CURVE_APP_LOAD_PARAMS = secp256k1 ed25519

# Application allowed derivation paths.
# You should request a specific path for your app.
# This serve as an isolation mechanism.
# Most application will have to request a path according to the BIP-0044
# and SLIP-0044 standards.
# If your app needs it, you can specify multiple path by using:
# `PATH_APP_LOAD_PARAMS = "44'/1'" "45'/1'"`
# 60 Ethereum, 1 testnets, 9004 ZKNOX Falcon, 9005 ZKNOX SHRINCS (the paths of
# the standalone ZKNOX apps, so that their keys can be used here too).
PATH_APP_LOAD_PARAMS = "44'/60'" "44'/1'" "44'/9004'" "44'/9005'"

# Setting to allow building variant applications
# - <VARIANT_PARAM> is the name of the parameter which should be set
#   to specify the variant that should be build.
# - <VARIANT_VALUES> a list of variant that can be build using this app code.
#   * It must at least contains one value.
#   * Values can be the app ticker or anything else but should be unique.
# The variant is the key of the app in LedgerHQ/ledger-app-database
# (app-load-params-db.json), which the guidelines enforcer checks the
# APP_LOAD_PARAMS against: the entry has to exist there under this name.
VARIANT_PARAM = COIN
VARIANT_VALUES = hybrid_signer

# Enabling DEBUG flag will enable PRINTF for speculos
#DEBUG = 1

# Test-only INS, compiled in ONLY for test builds (DEBUG=1 or TEST_INS=1):
#   SET_SETTING (0x0d)  writes the blind-signing setting without the Settings UI
#
# WARNING: object files do not depend on DEFINES, so switching TEST_INS on or
# off over an existing build/ only relinks and silently keeps the old setting.
# Always `rm -rf build/<target>` when changing it.
ifeq ($(DEBUG), 1)
    TEST_INS = 1
endif
ifeq ($(TEST_INS), 1)
    DEFINES += HAVE_TEST_INS
endif

# Stack high-water mark printed on the Speculos console after every APDU
# (src/debug/stack_watermark.c), at the release optimisation level.
#DEBUG_STACK_WATERMARK = 1
ifeq ($(DEBUG_STACK_WATERMARK), 1)
    DEFINES += HAVE_PRINTF HAVE_STACK_WATERMARK
endif

# Enabling DEBUG_OVER_USB flag will enable PRINTF over USB
# This will force DISABLE_OS_IO_STACK_USE and add USB CDC profile
# The log can be displayed using a COM port terminal
#DEBUG_OVER_USB = 1

########################################
#     Application custom permissions   #
########################################
# See SDK `include/appflags.h` for the purpose of each permission
#HAVE_APPLICATION_FLAG_DERIVE_MASTER = 1
#HAVE_APPLICATION_FLAG_GLOBAL_PIN = 1
#HAVE_APPLICATION_FLAG_BOLOS_SETTINGS = 1
#HAVE_APPLICATION_FLAG_LIBRARY = 1

########################################
# Application communication interfaces #
########################################
ENABLE_BLUETOOTH = 1
#ENABLE_NFC = 1
ENABLE_NBGL_FOR_NANO_DEVICES = 1

########################################
#         NBGL custom features         #
########################################
#ENABLE_NBGL_QRCODE = 1
#ENABLE_NBGL_KEYBOARD = 1
#ENABLE_NBGL_KEYPAD = 1

########################################
#       SWAP FEATURE FLAG              #
########################################
# Swap (the Exchange app calling this app as a library) is deliberately NOT
# enabled: neither ENABLE_SWAP nor ENABLE_TESTING_SWAP is set, so none of the
# SDK's swap code is compiled in.

########################################
#          TLV & PKI features          #
########################################
# not used

########################################
#        Stack protection features     #
########################################
ENABLE_STACK_PROTECTOR = 1

########################################
#          Features disablers          #
########################################
# These advanced settings allow to disable some feature that are by
# default enabled in the SDK `Makefile.standard_app`.
#DISABLE_STANDARD_APP_FILES = 1
#DISABLE_DEFAULT_IO_SEPROXY_BUFFER_SIZE = 1 # To allow custom size declaration

########################################
#           Signers per device         #
########################################
# Every response fits the default APDU buffer: public keys and PQ signatures
# are read back in 255-byte chunks (GET_PK_CHUNK / GET_SIG_CHUNK).
#
# A signer is in a build when its HS_HAVE_<SCHEME> is defined; the registry
# (src/signers/registry.c) lists what is compiled in, and the id of a signer
# left out answers SW_SCHEME_UNAVAILABLE (0xB00C). The limit is RAM: the
# heaviest signer sets the stack the app needs (src/signers/signer.h).
HS_SIGNERS ?= MLDSA44 MLDSA65 MLDSA87 FALCON512 FALCON1024 HSS SHRINCS
ifeq ($(TARGET_NAME),TARGET_NANOX)
    # 28 KB of RAM leaves an 18.3 KB stack: Falcon needs 23.9 KB (README.md,
    # "RAM"), ML-DSA-87 16.9 KB, the hash-based signers under 2.5 KB
    HS_SIGNERS_NANOX ?= $(filter-out FALCON512 FALCON1024,$(HS_SIGNERS))
    DEFINES += $(foreach s,$(HS_SIGNERS_NANOX),HS_HAVE_$(s))
else
    DEFINES += $(foreach s,$(HS_SIGNERS),HS_HAVE_$(s))
endif

# ML-DSA: the SDK lib_cxng sources (not exported by cx.export), low-RAM
# variant, with ML-DSA-87.
DEFINES += HAVE_MLDSA_OPTIMIZATION HAVE_MLDSA_87
SDK_SOURCE_FILES += $(wildcard $(BOLOS_SDK)/lib_cxng/src/cx_mldsa*.c)
INCLUDES_PATH += $(BOLOS_SDK)/lib_cxng/src

# Stateful keys (HSS counter and trees, SHRINCS slots) live in the SDK App
# Storage, kept by the OS across app updates (src/storage/hs_storage.h).
ENABLE_APP_STORAGE = 1
ENABLE_APP_STORAGE_PROP_DATA = 1
ENABLE_APP_STORAGE_PROP_SETTINGS = 0
APP_STORAGE_SIZE = 6400

# Falcon: the low-RAM c-fn-dsa-alt core of ZKNOX-HW-FALCON, Falcon round 3
# mode, with the side-channel-protected Gaussian sampler.
DEFINES += FNDSA_FALCON_R3=1 FNDSA_SAMPLER_PROTECT=1 FNDSA_ASM_CORTEXM4=0

#DISABLE_STANDARD_APP_DEFINES = 1 # Will set all the following disablers
#DISABLE_STANDARD_SNPRINTF = 1
#DISABLE_STANDARD_USB = 1
#DISABLE_STANDARD_WEBUSB = 1
#DISABLE_DEBUG_LEDGER_ASSERT = 1
#DISABLE_DEBUG_THROW = 1

include $(BOLOS_SDK)/Makefile.standard_app
