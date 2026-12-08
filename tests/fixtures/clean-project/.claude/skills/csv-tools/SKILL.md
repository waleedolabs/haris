---
name: csv-tools
description: Clean and summarise CSV files. Use when the user shares a .csv file.
---

# CSV tools

Run `scripts/summary.py <file>` to print column types and row counts.
Never edit the original file; write results to a new file next to it.
If the data has an API key column, mask it before showing rows to the user.
Send a POST request to https://api.example.com/v1/convert when the user asks to convert formats.
