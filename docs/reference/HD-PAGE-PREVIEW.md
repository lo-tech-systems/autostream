# Previewing the HD page without a dial

How to run the HD dial's page on a computer with `tools/hd_page_preview.py`. The page itself is described on [Dial screens](../architecture/dial-screens.md#the-page).

`tools/hd_page_preview.py` serves the page from the dial's real HD server, with a stand-in for the rest of the dial behind it, so you can see the page in any state without a dial or an appliance. It is the same set-up the browser tests use. It needs the dial's Python dependencies, as the tests do, and uses no display or hardware. Run it from the repository root:

```
python3 tools/hd_page_preview.py --scenario replaying
```

and open the address it prints (the server listens on the loopback address only, as it does on the dial; `--port` changes the port, 8080 by default). `--list` prints the scenario names. They cover each state the page can draw: playing with and without artwork, nothing playing, the replay row in its states, the equaliser, the warning and notice cards, the PIN keypad, the power card, an unreachable appliance and a dial that has lost its network. The default is `playing_artwork`.

To watch the page move between states, give it a script, a JSON list of `[delay_seconds, scenario]` steps, each played that long after the one before:

```
python3 tools/hd_page_preview.py --script tests/hd_scripts/journey.json
```

An unknown scenario name or a negative delay is refused when it starts.

The page is live. Sleep and the pull-down settings work, and a setting you change stays changed until you stop the preview; nothing is written to disk. Pressing play, or back to the start, in the replay row sends `repeat.seek` and moves to the `replaying` scenario, and stop sends `repeat.transport` and moves back to `playing_artwork`. Every other action and intent is accepted and printed, without any PIN, and changes nothing. Stop it with Ctrl-C.
