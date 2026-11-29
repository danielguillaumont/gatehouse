# Scene 1: a rug-pulled MCP server is blocked.
# Rendered on Ubuntu by .github/workflows/demo-gif.yml:  vhs demo/demo.tape  ->  docs/assets/demo.gif
# The first frame is the finished run (the block in red), held for 7 s, so a static
# preview or a two-second glance shows the outcome; then the story replays step by step.
Output docs/assets/demo.gif

Require uv
Set Shell "bash"
Set FontSize 15
Set Width 1300
Set Height 1000
Set Padding 24
Set Theme "Dracula"
Set TypingSpeed 40ms
Set WindowBar Colorful

# Warm up uv, then run the whole demo while hidden: the GIF opens on its result.
Hide
Type "uv run python -c pass && clear" Enter
Sleep 8s
Type "uv run python demo/run_demo.py" Enter
Wait+Screen@120s /state and events/
Show
Sleep 7s

# Replay, step by step.
Hide
Type "clear" Enter
Sleep 500ms
Show
Type "uv run python demo/run_demo.py --pause" Sleep 700ms Enter
Sleep 3s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Enter Sleep 4s
Sleep 4s
