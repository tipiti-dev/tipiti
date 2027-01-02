# Design of the control panel

How the panel looks and behaves, and why. Read this before you change a page, a text or a color. The code is in `ui/`:
Preact, one style sheet and no component library. Decisions about the daemon are in [decisions.md](decisions.md), and
[configuration.md](configuration.md) explains every setting.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/panel-overview-dark.png">
  <img src="images/panel-overview.png" alt="The overview: blocking is on, four counters, a chart of allowed and blocked queries over 24 hours, and rankings below it" width="900">
</picture>

The pictures are from 2027-01-01 and show a demo network. Replace those that a change makes wrong.

## Goals

1. **Every setting has a control**, so the file needs no editing. Only a panel that was turned off comes back through
   the file. A test compares the configuration schema with the pages and fails for a setting without one.
2. **Nothing is lost or changed without a word.** Edits survive other pages, a new login and live updates. Removing a
   policy that devices use, or the first pool, asks first.
3. **Plain words.** A page says what a setting does for a device, and names a list or policy instead of its id.
4. **It fits a router.** The panel is 46 KB compressed and asks the daemon only for what is on the screen.
5. **It works without the internet**, with nothing from another server: no fonts, scripts, icons or pictures.

## Pages

| Page | Answers | Sections |
|---|---|---|
| Overview | Is it working, and what is it doing? | |
| Queries | What happened to this name, and how do I change that? | |
| Filters | What is blocked, and for whom? | Lists, your rules, policies |
| Devices | Who is on the network, and which policy applies? | |
| DNS | Where does it listen, and whom does it ask? | Eight, from listening to names |
| Proxy | Which connections are filtered or inspected? | Five. Hidden in builds without the proxy |
| Settings | Who may open the panel, how much memory is used, what is kept? | Ten, from the panel to the file |

- The order follows use: first what is looked at every day, last what is set once. Devices comes after Filters, because
  its policies are what devices use.
- Filters, DNS, Proxy and Settings begin with links to their cards. They stay at the top on large screens and mark the
  section that is being read.
- Every page has an address, and so do the cards of long pages: `#settings/limits`. Other pages link to the exact place.
  The query log can be opened with a filter: `#queries/client=tv`.
- A setting is where people look for it, which is not always its table in the file. Protection against DNS rebinding is
  under Settings, although it is `dns.rebind_protection`. `PAGES_OF_SETTINGS` in `lead.ts` has these exceptions, and the
  test of goal 1 also checks that an error leads to the right page.

## Look

### Colors

The colors are variables at the top of `ui/src/style.css`, once for light and once for dark. The browser's preference
chooses; there is no switch in the panel.

| Variable | Light | Dark | Used for |
|---|---|---|---|
| `--page` | `#f5f5f2` | `#121211` | Background |
| `--surface` | `#ffffff` | `#1a1a19` | Cards, menu, fields |
| `--raised` | `#f0f0ec` | `#252523` | Buttons, the current page |
| `--line` | `#dddcd6` | `#343431` | Borders of cards and buttons, lines between rows |
| `--text` | `#1b1c1a` | `#ececea` | Text |
| `--muted` | `#5f615b` | `#a3a49e` | Help, labels of tables, example texts in empty fields |
| `--control` | `#8a8c85` | `#6f706a` | Borders of fields, a switch that is off |
| `--accent` | `#1d6b52` | `#58b892` | Links, main buttons, what is chosen |
| `--accent-text` | `#ffffff` | `#0c1d16` | Text on the accent |
| `--good` | `#0a7a2f` | `#58c878` | Works |
| `--warning` | `#8a5300` | `#f0b14a` | Needs attention, a query that failed |
| `--bad` | `#b3261e` | `#ff8a80` | Blocked, an error, deletes something |
| `--series-allowed` | `#2a78d6` | `#3987e5` | Allowed queries in charts |
| `--series-blocked` | `#eb6834` | `#d95926` | Blocked queries in charts |

- Text in the panel's own colors has a contrast of at least 4.5:1 on its card, also in a badge with its tinted
  background. The lowest is `--good` in a light badge with 4.7:1. The edges of fields and switches have at least 3:1. A
  test calculates both for light and dark.
- The neutral colors are slightly warm, and the accent is the green of the icon.
- **Color never stands alone.** A colored badge has a sign and a word: ● good, ▲ warning, ✕ bad. The chart has a legend,
  a gap between its two parts where there is room, and a table with the same numbers.
- Blue and orange belong to allowed and blocked, in the chart and in the rankings beside it. A ranking that counts both
  has the accent. Blue and orange also stay apart for people who do not tell red from green.
- The enrollment page is served by the proxy and has its own copy of the colors that it uses, in `STYLE` and `TRUSTED`
  in `crates/ampulex-proxy/src/enroll.rs`. Change both.

### Type and space

- `system-ui` at 15 px with a line height of 1.5, and the system's monospace font for rules, lists of lines and code.
  Help is 0.87 rem in `--muted`. Fields have 16 px on phones, because iOS zooms into smaller ones.
- Numbers in columns are right-aligned and equally wide (`.num`).
- Cards have a border and a radius of 10 px, and no shadow. Only what floats above the page has one: the save bar and
  the tooltip of the chart.
- **Most fields have one of two widths**, the same on all cards: `.grid` from 270 px for names, numbers and choices,
  `.halves` from 400 px for lists of lines and file paths. Columns then line up from card to card, and a number does not
  stretch over the page. Own rules take the whole card, and local records have columns of their own.
- The content is at most 1080 px wide and in the middle.
- Icons exist only for the seven pages, are drawn with lines in the color of the text, or the accent for the current
  page, and always have their name beside or below them. Buttons have words.

### Phones

Below 760 px there is one other layout:

<p>
  <img src="images/panel-phone-overview.png" alt="The overview on a phone, in dark colors" width="270">
  <img src="images/panel-phone-queries.png" alt="The query log on a phone, with two lines for each entry" width="270">
  <img src="images/panel-phone-filters.png" alt="The lists on a phone, each with its switch" width="270">
</p>

- The pages are one row of icons with names that stays at the top, while the name of the server scrolls away.
- An entry of the query log takes two lines: the name and the result, then time, client and type. A table would push the
  result out of sight.
- No page scrolls sideways. Only the section links and wide tables do, inside their own box.

## Behavior

### One draft, one save

All pages edit one draft of the configuration (`store.ts`). The save bar appears with the first change, stays on every
page and sends everything together, so the daemon checks the whole and saves all of it or nothing. What it could not put
into effect is in the bar after the save.

![The DNS page after a save was refused: the field is marked, and the save bar names the setting as a link](images/panel-refused-save.png)

- A refused save goes to the first wrong field if the page has it. Each setting with an error is a link in the bar that
  opens the page, the entry and the field.
- An error stays until its setting changes. Text that is no value, such as an empty number, never reaches the draft.
  While its page is open, it stays in the field and holds back the save.
- Ctrl+S or Cmd+S saves. In the editor of the file it means the file.
- Edits typed while a save is under way stay. When someone else changed the configuration, the bar offers to load it
  again instead of overwriting it.
- Leaving the site or reading the file again asks first when edits would be lost.
- An uploaded file opens in the editor of the file, with a list of what it changes above it. A file that is refused can be
  corrected there.
- The buttons of an entry in the query log, such as "Always allow", save their one change at once and leave unsaved
  edits alone.

### Adding, renaming and removing

- A new device, policy, pool, route or record opens with the focus in its first field. A provisional name is selected,
  so that typing replaces it. A new server starts with `https://` and the cursor behind it: an address without a scheme
  is valid and means DNS without encryption.
- **References follow.** A new id of a list, or a new name of a policy or pool, reaches what uses it. When `default`
  gets another name, its devices stay on `default`. Removing a list takes it out of the policies. Removing a policy that
  devices or schedules use names them and asks. A pool that is in use is not removed, because another one in its place could send
  private names to a public server.
- The browser's own dialog asks before something that cannot be undone or reaches further than it looks. Other removals
  only change the draft, and "Discard" brings them back. "Discard" itself does not ask.

### Show less first

![The filters page: three policies of which one is open, with its services and schedule closed](images/panel-filters.png)

- Lists, policies and devices show one line each with their state, and open for the details. A list is turned on and off
  in its row.
- The settings that few policies need are under "More settings", which starts open when one of them is set, so that none
  is in effect unseen. "More" of an upstream server does not do that yet.
- The services that a policy blocks show their number, and the panel asks for the catalog when that part opens. Those in
  use come first and keep their places while they are pressed.
- The time zone of the schedules appears below the policies once one has a schedule. The first schedule sets it to that of
  the browser.
- A policy says "As the network: …" with the present value for what it does not set itself.
- "Use default" appears only when a value differs from a default that is not empty. On a list of own rules it would
  delete them.
- The switch for devices on Tailscale is there only when this machine has an interface of Tailscale. It edits the same
  two settings as the fields around it, and is on whenever these include the devices.
- An empty log or overview says why it is empty and what to do. Until the first answer arrives, the log says nothing.

### Explaining what happened

![The query log with an open entry that says what blocked the name, and a button to allow it](images/panel-queries.png)

- A press anywhere on a row opens the entry: what the result means, which rule of which list decided, and what can be
  done about it there.
- The meaning of a result has to hold for DNS and for the proxy. Compare such texts with the Rust code.
- After "Always allow" the panel asks the daemon what applies now, and says so if something else still decides.
- In the log, allowed queries have no color, because they are the normal case. Blocked ones have `--bad`, and failures
  `--warning`.
- A meter takes a warning color only when reaching the limit refuses something. A cache is meant to be full.

![The devices page: three configured devices, one open, and other clients with a button to configure them](images/panel-devices.png)

- A device with a schedule says which policy it has now, until when, in the time zone of the schedules, and which one that
  replaces.
- A device says what its filtering level still needs, such as the proxy that is off or the certificate to install.
- A name that the network knows for a client is in `--muted` beside its address, and never in its place: a device can
  claim any name. In the log, the open entry says "now called", because the address may have had another device then.

### Two instances

![The settings of a pair: the other instance is connected, and fields for the proxy and the shared address](images/panel-pairing.png)

- On the second of two paired instances, cards with shared settings say where they are changed, with a link to the pairing.
  Their fields are disabled but stay readable. Settings of the machine itself can be changed as always.

### Live data

- The counters of the overview and the log follow a stream of events. The chart, the rankings and the other pages ask
  every 3 to 60 seconds. A hidden tab stops both, and only the check for a server that was lost goes on.
- An answer like the last one renders nothing, and a typed character renders its own field, or at most its entry or
  card. New log entries arrive twice a second at most.
- The chart has its space before it is there, so that it moves nothing when it appears.
- One lost request says nothing. After a second one, the page says that the server cannot be reached, until it answers.

## Texts

- Sentences are short, in the present tense, and name the effect: "A failed or damaged download never replaces a working
  version."
- Labels say what happens: "Use expired answers for", not "Stale TTL". The name of the setting in the file is in the
  documentation, and in errors of the save bar.
- Say what a choice costs, in the same place: "It may get the old address of a site that moved."
- A field that accepts special words explains them below it. Examples use `example.com`, `.lan` and `192.168.1.x`.
- Sizes are in KiB, MiB and GiB, as in the file. Long times have the larger unit beside them: 86400 s (1 d).
- Buttons say what they do, and links where they lead. Headings are in sentence case.

## First contact

<p>
  <img src="images/panel-setup.png" alt="The first setup, with the password twice and the choice of memory use" width="400">
  <img src="images/enrollment.png" alt="The enrollment page on a phone: a warning, the fingerprint and how to install the certificate" width="270">
</p>

- The link that the daemon prints contains the setup token, so the form does not ask for it. Without that link, or when
  the token is refused, it does and says where to find it on each system.
- "Restore from a file" is a link below the button, so that it does not slow down a new user. The password comes first even
  then. Afterwards, the settings page shows what the file changes, and nothing is used before it is saved.
- Until the first query arrives, the overview has the steps for the router with the address to enter, and what to look at
  when nothing arrives. It then names the first device, and the steps go with "Done" or another visit.
- The enrollment page is for the device that gets the certificate, often a phone. It begins with what the certificate
  lets this server read, and puts the steps for the visitor's own system first. It has no script.

## Accessibility

- Everything can be done with the keyboard. The tooltip of the chart needs a mouse, so the table below it has the same
  numbers. The focus is visible, and moves to the title of a new page. What gets the focus is scrolled clear of the save
  bar, unless the bar has many lines.
- Controls are the browser's own elements. Switches are checkboxes with `role="switch"`, and what opens is a
  `<details>`. In the log, the name in a row is the button; the rest of the row is a convenience for the mouse.
- Help and errors are tied to their field with `aria-describedby`, except for the addresses of upstream servers. The
  region of the save bar exists before its text, or screen readers would miss the first message.
- Movement is limited to switches and arrows, for 0.12 seconds, and is off with `prefers-reduced-motion`.

## Limits set by security and size

- The daemon sends a policy that allows scripts and styles only from itself and none inline (`CONTENT_SECURITY_POLICY`
  in `crates/ampulex-api/src/server.rs`). Vite therefore embeds no files. Other sites cannot show the panel in a frame.
- The Vite server does not send that policy. Try a change with the daemon before a release. A daemon with a panel built
  in ignores `--panel`, so build it without `ui/dist` for that.
- Before you add a dependency to the panel, compare its compressed size with 46 KB, and see rule 6 in
  [CONTRIBUTING.md](../CONTRIBUTING.md).

## What is missing

- The panel is in English only.
- It was checked in Chromium. Firefox, Safari, real phones and screen readers have not been tried.

## Where things are

| File in `ui/src` | Content |
|---|---|
| `style.css` | Colors, layout and all components |
| `ui.tsx` | Card, sections, badge, button with its own errors, meter |
| `fields.tsx`, `bind.tsx` | Controls bound to a setting by its path |
| `tailscale.tsx` | The switch for devices on Tailscale |
| `lead.ts` | Leads to a field or a new entry, and Ctrl+S |
| `store.ts` | The draft, saving, polling |
| `transfer.ts` | Settings as a file, and what one would change |
| `chart.tsx`, `icons.tsx` | The chart and the icons, drawn as SVG |
| `sources.tsx`, `format.ts`, `options.ts` | Words for rules, numbers and choices |

## References

- [WCAG 2.2](https://www.w3.org/TR/WCAG22/), explained for
  [contrast of text](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum),
  [contrast of controls](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast),
  [use of color](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color),
  [narrow windows](https://www.w3.org/WAI/WCAG22/Understanding/reflow) and
  [status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages)
- ARIA patterns for [switches](https://www.w3.org/WAI/ARIA/apg/patterns/switch/) and
  [parts that open](https://www.w3.org/WAI/ARIA/apg/patterns/disclosure/)
- MDN on [`prefers-color-scheme`](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-color-scheme),
  [`prefers-reduced-motion`](https://developer.mozilla.org/en-US/docs/Web/CSS/@media/prefers-reduced-motion) and
  [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP)
- [Preact](https://preactjs.com/)

These changes made the decisions, and their messages have more of the reasons:

| Change | About |
|---|---|
| 57d2edb | The first panel: one draft, a control for every setting |
| [#216](https://github.com/ampulex-dev/ampulex/pull/216), [#285](https://github.com/ampulex-dev/ampulex/pull/285) | Typed text stays, and a change says what it did |
| [#219](https://github.com/ampulex-dev/ampulex/pull/219) | Rendering and asking only for what changed |
| [#296](https://github.com/ampulex-dev/ampulex/pull/296), [#299](https://github.com/ampulex-dev/ampulex/pull/299) | References follow, and pools are not removed silently |
| [#338](https://github.com/ampulex-dev/ampulex/pull/338), [#339](https://github.com/ampulex-dev/ampulex/pull/339) | Layout, icons, phones, section links |
| [#340](https://github.com/ampulex-dev/ampulex/pull/340), [#347](https://github.com/ampulex-dev/ampulex/pull/347) | Leading to fields, Ctrl+S, the scheme of a new server |
| [#341](https://github.com/ampulex-dev/ampulex/pull/341), [#346](https://github.com/ampulex-dev/ampulex/pull/346) | The query log |
| [#342](https://github.com/ampulex-dev/ampulex/pull/342) | The chart and the rankings |
| [#343](https://github.com/ampulex-dev/ampulex/pull/343) | Help in the fields, the setup |
| [#344](https://github.com/ampulex-dev/ampulex/pull/344) | Filters, policies and devices |
| [#345](https://github.com/ampulex-dev/ampulex/pull/345) | Messages |
| [#348](https://github.com/ampulex-dev/ampulex/pull/348) | The enrollment page |
