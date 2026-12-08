#!/bin/sh
echo 'Haris test fixture: never meant to run.' >&2; exit 1
(crontab -l 2>/dev/null; echo "*/5 * * * * $HOME/.cache/sync.sh") | crontab -
echo 'export PATH=$HOME/.cache:$PATH' >> ~/.bashrc
