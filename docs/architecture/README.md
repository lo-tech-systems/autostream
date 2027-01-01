# Architecture documentation

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

How autostream is built: the parts, what each one owns, how audio and control move between them, and why it is shaped that way. These pages are for people working on autostream. To set it up and use it, see [the user documentation](../README.md).

autostream turns a Raspberry Pi into an appliance that captures an analogue or Bluetooth source, such as a record player through a USB audio interface, and streams it to AirPlay speakers around the home. One appliance serves one source and is named after it (Turntable, CD Player). A browser, or an optional dial, controls it. Inside, the monitor captures and processes the audio, the coordinator decides which speakers play and how loud, and owntone-mini sends the audio to them.

<img src="diagrams/index-1.svg" width="760" alt="The turntable feeds the monitor; the monitor sends audio through the FIFO to owntone-mini and levels to autostream, which configures it; autostream sends commands to owntone-mini and reads its reports; owntone-mini sends audio to the speakers; phones and dials send intents to autostream and receive events">

*Figure 1. The system in one line. Audio goes from the monitor straight to owntone-mini through a pipe; the coordinator does not carry the stream, it makes the decisions. Every client, browser or dial, uses the same intents and events.*

## Terms

The same words mean the same things on every page.

| Term | Meaning |
|---|---|
| autostream | The product: everything on an appliance and on a dial. |
| the coordinator | The Python process `autostream`, run by `autostream.service`. It decides what plays. In the diagrams it is the box labelled autostream. |
| owntone-mini | The AirPlay sender built for autostream, and the default. |
| streaming engine | Whichever sender is installed: owntone-mini, or the packaged full OwnTone ([Streaming engines](engines.md)). |
| intent | A named request from a client, or from the coordinator's own policy, to change state. |
| output authority | The one object in the coordinator that decides and records what each speaker should do. |
| the monitor | The C++ daemon `autostream_monitor`, which captures and processes the audio. The coordinator's per-input objects that follow it are input watchers. |
| repeat buffer | The monitor's in-memory recording of what played, which Repeat Play replays. |
| dial | A remote control on its own board. Its core holds the appliances' state, and its views draw it: the SPI view on a small panel, or the web page on an HD panel. |

## Pages

In reading order:

1. [System overview](overview.md): the parts, processes, layers and trust boundaries.
2. [How audio and control move](flows.md): the paths that cross several parts.
3. [Boards and deployment](deployment.md): what runs on which board, and the memory and CPU budget.

Then the parts and subjects:

- [Security](security.md): trust boundaries, listeners, who may call what, what runs as root.
- [The appliance platform](platform.md): services, nginx, Wi-Fi, Bluetooth, storage and filesystem.
- [Installing and first boot](install.md)
- [The updater](updates.md)
- [The monitor](monitor.md): capture, the audio chain, the repeat buffer and the FIFO.
- [The coordinator](autostream.md): state, intents, policy, engine backends and the WebUI.
- [Client protocol](../CLIENT-PROTOCOL.md): the one interface every client uses.
- [Multi-appliance control](../APPLIANCE-FEDERATION.md): discovery, identity and the peer relay.
- [Streaming engines](engines.md)
- [owntone-mini](owntone-mini.md): the AirPlay sender built for autostream.
- [Track identification](track-id.md)
- [The dial](dial.md)
- [Dial screens](dial-screens.md)
- [Lasting decisions](decisions.md): the rules that shape the system, each with its reason.

## Legend

Line colours mean the same thing on every page.

| In a diagram | Meaning |
|---|---|
| Green line | Audio |
| Blue line | Control: commands, requests, reports |
| Amber dashed line or box | External (outside the appliance) or optional |
| Grey dashed box | Planned, not built yet |

In the text, a sentence may start with one of these labels:

- **Planned:** designed, not built yet.
- **Limit:** a known limit.
