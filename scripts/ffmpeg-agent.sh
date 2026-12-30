#!/bin/sh
# ffmpeg for background work started by root: contact sheets, film encodes, audio mixes.
#
# ffmpeg opens threads for every CPU it is allowed to use, so a few at once can take most of
# the server. A root caller therefore joins the same eight CPUs as the shared test browsers
# (see agent-batch). Any other account, such as a website that converts an upload, runs the
# program directly and keeps every CPU. Arguments, pipes, signals and exit status are untouched.
#
# Install: put the real program at /usr/local/libexec/ffmpeg and point /usr/local/bin/ffmpeg here.
# Update:  replace /usr/local/libexec/ffmpeg only.
# Undo:    mv -f /usr/local/libexec/ffmpeg /usr/local/bin/ffmpeg
real="${FFMPEG_AGENT_EXEC:-/usr/local/libexec/ffmpeg}"

if [ ! -x "$real" ]; then
    echo "ffmpeg-agent: $real is missing or not executable. Put the real ffmpeg program there." >&2
    exit 127
fi
if [ "$(id -u)" -eq 0 ]; then
    script=$(readlink -f -- "$0")
    batch="${script%/*}/agent-batch"
    if [ -x "$batch" ]; then
        exec "$batch" "$real" "$@"
    fi
fi
exec "$real" "$@"
