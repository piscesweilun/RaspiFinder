#!/bin/bash
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

# Check if python3 is available
if command -v python3 &>/dev/null; then
    python3 raspi_finder.py
else
    echo "Python 3 is not installed or not found in PATH."
    echo "Please install Python 3 to run RaspiFinder."
    echo "Press Any Key to exit..."
    read -n 1
fi
