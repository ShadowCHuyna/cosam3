LIB_NAME        = cosam3

CC = gcc
AR = ar 

STD             ?= c23
CFLAGS_STD      = -std=$(STD)

PLATFORM        ?= linux

DEBUG           ?= 1

ifeq ($(DEBUG),1)
    CFLAGS_DEBUG = -g -DDEBUG
else
    CFLAGS_DEBUG = -DNDEBUG
endif

OPTIMIZE        ?= -O2

# Флаги предотвращения агрессивных оптимизаций на основе неопределённого поведения (UB)
#   -fwrapv                         - знаковое переполнение заворачивается (2's complement),
#                                     предотвращает удаление проверок переполнения компилятором
#   -fno-strict-overflow            - запрещает компилятору строить оптимизации на предположении об отсутствии переполнения
#   -fno-strict-aliasing            - запрещает оптимизации на основе правил strict aliasing
#   -fno-delete-null-pointer-checks - запрещает удаление проверок указателя на NULL после его разыменования
CFLAGS_UB_SAFE  ?= -fwrapv -fno-strict-overflow -fno-strict-aliasing -fno-delete-null-pointer-checks

# Compiler flags
LDFLAGS         = 
CFLAGS          = $(CFLAGS_STD) $(CFLAGS_DEBUG) $(OPTIMIZE) $(CFLAGS_UB_SAFE) -Wall -Wextra -fPIC $(LDFLAGS)

# Directories
INC_DIR         = .
SRC_DIR         = src
BUILD_DIR       = build
OBJ_DIR         = $(BUILD_DIR)/obj
BIN_DIR         = $(BUILD_DIR)/bin
EXAMPLES_DIR    ?= examples

# Tests
TEST_DIR         = tests
TEST_BUILD_DIR   = $(BUILD_DIR)/tests
TEST_BIN_DIR     = $(TEST_BUILD_DIR)/bin


# Platform library and header distribution directories
LIB_PLATFORM_DIR = $(BUILD_DIR)/lib/$(PLATFORM)
LIB_INC_DIR      = $(LIB_PLATFORM_DIR)/include