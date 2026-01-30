#!/bin/bash

echo "Cleaning build files..."

# Clean host using Makefile
cd host && make clean 2>/dev/null && cd ..

# Remove ta/out directory
if [ -d "ta/out" ]; then
    echo "Removing ta/out directory..."
    rm -rf ta/out
    echo "ta/out directory removed"
else
    echo "ta/out directory does not exist"
fi



# Extract UUID from header file and remove corresponding .ta file
if [ -f "ta/include/acipher_ta.h" ]; then
    # Extract full UUID from TA_HELLO_WORLD_UUID macro
    UUID=$(grep -A 2 "TA_ACIPHER_UUID" ta/include/acipher_ta.h | \
           grep -v "TA_ACIPHER_UUID" | \
           tr -d ' \t{}' | \
           sed 's/0x//g' | \
           tr -d '\n\\' | \
           sed 's/,//g' | \
           sed 's/\([0-9a-f]\{8\}\)\([0-9a-f]\{4\}\)\([0-9a-f]\{4\}\)\([0-9a-f]\{4\}\)\([0-9a-f]\{12\}\)/\1-\2-\3-\4-\5/')
    
    if [ -n "$UUID" ]; then
        echo "Found UUID: $UUID"
        # Remove .ta file from /lib/optee_armtz/
        if [ -f "/lib/optee_armtz/${UUID}.ta" ]; then
            echo "Removing /lib/optee_armtz/${UUID}.ta"
            sudo rm -f "/lib/optee_armtz/${UUID}.ta"
        else
            echo "TA file /lib/optee_armtz/${UUID}.ta not found"
        fi
    else
        echo "Could not extract UUID from header file"
    fi
else
    echo "Header file ta/include/hello_world_ta.h not found"
fi

echo "Done!" 