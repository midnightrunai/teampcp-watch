"""
teampcp-check — Scan your Python environment for TeamPCP supply chain compromises.

Usage:
    teampcp-check                          # scan all installed packages
    teampcp-check --package litellm        # check a specific package
    teampcp-check --package telnyx --version 4.87.1

Data source: https://github.com/midnightrunai/teampcp-watch
API: https://midnightrun.ai/teampcp-watch/api/packages
"""

__version__ = "1.0.0"
__author__ = "Midnight Run AI"
__url__ = "https://github.com/midnightrunai/teampcp-watch"
