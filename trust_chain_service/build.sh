#!/bin/bash

CURDIR=`pwd`

# This expects that this is place as a first level folder relative to the other
# OP-TEE folder in a setup using default repo configuration as described by the
# documentation in optee_os (README.md)
ROOT=${PWD}
ROOT=`dirname $ROOT`

echo "pwd: ${PWD}"
echo "root: ${ROOT}"
# Path to the toolchain
export PATH=/opt/toolchains/aarch64/bin:$PATH

# Path to the TA-DEV-KIT coming from optee_os
export TA_DEV_KIT_DIR=${ROOT}/link/export-ta_arm64/
echo "TA_DEV_KIT_DIR: ${TA_DEV_KIT_DIR}"
#./link/export-ta_arm64/mk/ta_dev_kit.mk

# Path to the client library (GP Client API)
export TEEC_EXPORT=${ROOT}/link/export
echo "TEEC_EXPORT: ${TEEC_EXPORT}"

export PLATFORM=ft

# Toolchain prefix for user space code (normal world)
HOST_CROSS_COMPILE=aarch64-linux-gnu-
# Build the host application
cd $CURDIR/host
make CROSS_COMPILE=$HOST_CROSS_COMPILE $@ 

# Toolchain prefix for the Trusted Applications
TA_CROSS_COMPILE=aarch64-linux-gnu-
# Build the Trusted Application
cd $CURDIR/ta
## make O=$CURDIR/ta/out CROSS_COMPILE=$TA_CROSS_COMPILE CFG_TEE_TA_LOG_LEVEL=4 $@
make O=$CURDIR/ta/out CROSS_COMPILE=$TA_CROSS_COMPILE $@

echo "copy ta to /lib/optee_armtz/"
#cp $CURDIR/host/KYEE_secure_storage $CURDIR/../../out/data/bin/ -f
#cp $CURDIR/ta/out/*.ta $CURDIR/../../out/data/optee_armtz/ -f
cp $CURDIR/ta/out/*.ta /lib/optee_armtz/ -f