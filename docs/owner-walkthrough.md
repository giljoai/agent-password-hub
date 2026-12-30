# Owner walkthrough — management website

A tour of each page of the Giljo Agent Password HUB website, for the owner.
The hub is a free community tool that you run on your own computer or
private LAN. All values below are made up. Never paste a real credential into
this document or into a ticket.

The security limit, every time: the hub stops secrets from leaking by
accident into chats, transcripts and logs. It does not protect against a
harmful agent that can run commands on your computer, or against a computer
that somebody else controls.

The side menu has five places: **Entries**, **Connected tools**, **Activity**,
and at the bottom **Settings** and **Help**. On a phone they are a bar at the
bottom. The top bar shows "Hub open", **Lock** and **Sign out**.

## 1. Start the hub on this computer (first start)

From the repository root, start the app on this computer only, with plain
HTTP for local use (cookies are not `Secure` when `GPH_SECURE_COOKIES=0`):

```bash
mkdir -p data
PYTHONPATH=src GPH_DB_PATH=data/vault.db GPH_SECURE_COOKIES=0 \
  .venv/bin/uvicorn --factory password_hub.app:create_full_app_from_env \
  --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/` in a browser on the hub computer. With no data
yet, the hub opens `/setup`.

1. **Set up your hub:** type a made-up owner password (for example
   `correct horse battery staple`) under **Choose an owner password** and again
   under **Type it again**. Choose **Next: your recovery key**.
2. **Save your recovery key:** the key shows one time, with **Copy**. Store it
   outside the hub now.
3. Tick **I stored the recovery key outside the hub** and choose **Finish and
   sign in**. The button works only after the tick.
4. Sign in with the password. You land on **Entries**.

Setup works only on the hub computer itself. From another computer, `/setup`
says so, and a setup request from another address gets HTTP 403.

## 2. Sign in, lock, sign out and recovery

- **Sign in** (`/sign-in`): one field and one button. A wrong password says how
  many tries are left this minute. After too many, wait one minute.
- **Lock** (top bar, posts `/lock`): closes the hub at once and ends every
  browser session. Tools cannot use it until you sign in. While "open by
  itself at start" is on, the button's tooltip says that a restart opens the
  hub again.
- **Sign out** (posts `/logout`): ends this browser only. The hub stays open
  for tools and other browsers.
- **Restart:** signs out every browser. By default the hub stays locked until
  you sign in. With "open by itself at start" on, the hub opens for tools at
  start, but it never signs anyone in (see section 9).
- If sign-in says that another program is using the data, the password was not
  refused. Wait a moment and try again.
- If sign-in says that an earlier restore did not finish, see
  [the quickstart](quickstart.md#a-restore-that-did-not-finish).
- **Lost the password? Use the recovery key** (`/recover`): type the recovery
  key and a new password two times, then choose **Next: your new recovery
  key**. The page shows a new recovery key one time, with the same "I stored
  it" tick. The old key stops working, everybody is signed out, and your
  entries and tools stay.

## 3. Entries

**Entries** (`/entries`) is the first page after sign-in. Each row shows the
name, the type, who can use it (with the tools' logos) and when it was last
changed. It never shows a secret value.

- **Search** looks in names, other names, descriptions, notes, type and where
  it is used.
- The filters: type, **who can use it** (No tools, Chosen tools, All tools) and
  **where it is used** (production, sandbox, test, lab). A change applies at
  once.
- Pages of 10, 25, 50 or 100 rows, with **Previous** and **Next**.
- **Import from files** starts the import (section 10).
- Retired entries are not in this list. They are in **Settings → Retired
  entries**.

## 4. Add an entry

Choose **Add entry** (`/entries/new`).

1. **Type:** choose one of the type tiles. The form then shows that type's
   fields, hints and default use.
2. **Name**, and an optional description.
3. **Who can use it:**
   - **No tools** — no connected tool can use it. The safest start, and the
     default.
   - **All tools** (marked risky) — each tool that may use all entries, also
     tools you connect later.
   - **Chosen tools** — tick each tool. A tool with a fixed entry list gets this
     entry added to its list.
4. **How they use it:** **Through the hub** (the hub uses the secret for the
   tool) and/or **With a one-time link**. Website logins, sudo / Linux admin
   passwords, recovery codes and secure notes are for you only and offer neither.
5. The secret, then **More fields (optional)**: other names, notes for agents,
   where it is used, and your own extra fields (**Add one more field**).
6. **Check the real access** shows which tools will really reach the entry,
   without saving.
7. **Make one.** You land on the entry page. A new SSH entry without a key gets
   a new key at once, and opens on its connection card.

**Or let an agent prepare it for you** lists tools that may create entries.
Copy the request into that tool's chat; you give the secret in private
through a one-time link.

If a save fails, the form keeps the name, description, other names, notes
and where it is used. It never keeps a secret you typed.

The nine types, with made-up values:

1. **SSH access** — host `host.example.test`, port `22`, user `deploy`. SSH
   passwords are not supported; use a key. Default: through the hub.
2. **Sudo / Linux admin** — machine, account and password. For you only; no
   agent can use it. Agents use sudo through an SSH entry with **Allow sudo**.
3. **API key or token** — address of the service `https://api.example.test`,
   token, and how the key is sent (`bearer`, `basic`, `header` or `query`).
   Default: through the hub and with a one-time link.
4. **Database** — host, port, database, user name and password. Default: with a
   one-time link.
5. **File credential** — a file, uploaded or pasted. Default: with a one-time
   link.
6. **Website login** — for you only.
7. **Recovery codes** — for you only.
8. **Secure note** — for you only.
9. **Other** — your own fields; each one is secret or plain. Default: with a
   one-time link.

## 5. One entry

The entry page (`/entries/<id>`) is a set of cards. Each card shows its facts,
and **Change** opens it for editing in place. Each save carries the revision
the page was loaded with; if somebody changed the entry in the meantime, the
hub refuses the save (HTTP 409) and changes nothing. Open it again and check.

- **Name** and **Description**, at the top, each with a pencil.
- **Who can use it:** No tools, Chosen tools or All tools, the logos of the
  tools, and **How they use it**. **Check the real access for every tool**
  shows what the hub really allows.
- **Secret:** the value hidden, with **Reveal**, **Copy** and **Older versions**.
  - **Reveal** may ask for your password again (after 300 seconds by default),
    then shows the value and hides it again after 120 seconds. The value never
    shows in the page source, the address or a list.
  - **Older versions** lists the last 10 secret values, each hidden until you
    choose to see it, with a button to bring that version back.
  - **Save new secret** replaces the value.
- **Connection** (SSH and API entries), see sections 5a and 5b.
- **Details:** other names, notes for agents, where it is used and your extra
  fields. **See all details** opens the full list; you can remove a field there.
- **New entry like this** starts a new entry with the same fields and no values.
- **Retire entry** hides the entry from every tool. A retired entry opens from
  **Settings → Retired entries** and shows **Bring back** and **Delete for good**.
- If a tool asked to retire the entry, a card links to the request.

### 5a. SSH entry

- **Generate key** makes an Ed25519 key pair. The hub keeps the private key as
  a secret and shows only the public key and its fingerprint, with **Copy
  public key** and a text for an agent that adds it to the server. The
  **Setup guide** lists the steps: make or import a key, put the public key on
  the server, test the connection.
- **Import an existing private key** takes a pasted key or a key file. A key
  with a passphrase, or a broken key, is refused with a reason.
- **Test connection** signs in with the key only, runs `true` and remembers the
  server's key.
- If the server's key changes later, the hub refuses with `HOST_KEY_CHANGED`
  and shows the new fingerprint with **Accept new host key**. Check that
  fingerprint another way before you accept it.
- **Allow sudo**, saved with **Save SSH settings**. It works only with a
  passwordless sudo rule on the server. The hub stores no sudo password.
- **Run command**, with an optional **Run with sudo**, runs one command and
  shows the exit code and output. It needs a remembered server key, so test
  the connection first.

### 5b. API entry

- **Address of the service:** only this address ever gets the key. The hub does
  not follow redirects.
- **How the key is sent:** `bearer`, `basic`, `header` or `query`. With `query`
  the page warns that the address can show up in server logs and browser
  history. Header mode has **Header name** and **Text before the key**; query
  mode has **Name in the web address**; basic mode has **User name**.
- **Allow writes:** off by default. While it is off, anything other than a
  read (GET or HEAD) is refused with `WRITES_NOT_ALLOWED`.
- **Send API call** sends one test call (method, path, query, headers, body)
  and shows the answer with the entry's secret values blanked out.

## 6. Connected tools

A tool is the AI program you work in, such as Claude Code, Codex or Cursor.
**Connected tools** (`/tokens`) lists each one with its logo, name, how many
entries it may use, its end date and when it was last used. The tabs
**Active**, **Ended** and **Stopped** filter the list.

### Connect a tool (five steps)

**Connect a tool** opens a panel. The step bar sits at the same place on
each step, right under the panel's title line. The X closes the panel.

1. **Choose:** pick your tool.
2. **Prepare:** **Copy setup prompt** and paste it into your tool's chat. The
   eye button shows the text first. Leave the panel open. When the tool asks,
   come back and choose **Create agent token**.
3. **Access:** the tool's logo and name, **Token name**, **When does it end?**
   (30 days by default, 90 days or Never) and **Which entries can it use?**
   (only entries you choose, which is the default and starts empty, or all
   entries including future ones). **Extra permissions** all start off.
   **Check effective access** shows what the tool will really reach. Then
   **Create token**.
4. **Token:** the token shows one time (the hub keeps only a hash of it).
   **Copy token**, and paste it only into the private place your tool prepared,
   never into a chat. **Where does it go?** shows the settings for your tool.
   Tick **I've saved the token privately** and choose **Continue**.
   **Discard & revoke** throws the token away. The X asks first if you did
   not tick the box, because the token never shows again.
5. **Check:** restart the tool (a normal restart) and ask it to search the hub.
   The optional usage rules teach the tool how to handle secrets.

### One tool

Open a tool from the list (`/tokens/<id>`):

- **Name**, with **Change**.
- **Which entries it can interact with:** all entries or chosen entries. When
  you take an entry out, any unused one-time link for it is deleted.
- **Its end date:** Never, 30 days from now or 90 days from now. After the end
  the hub refuses the tool and the tool says so; choose a new date here and the
  tool keeps the same token.
- **What it may do:** the extra permissions, each off until you turn it on.
  The change applies to the tool's very next call and shows on Activity.
  - **Create entries** (`create_entry`): the tool gets a one-time, write-only
    link to make a new entry.
  - **Update entry metadata** (`update_entry_metadata`): other names,
    description, notes and last known IP only. Addresses, keys, use, tool lists
    and secrets stay yours.
  - **Rotate secrets** (`rotate_secret`): replace one secret through a one-time,
    write-only link. The tool never reads the value.
  - **Request retirement** (`request_retirement`): ask you to retire an entry.
    Nothing changes until you approve (section 8).
- **Check the real access for every entry.**
- **Setup text** for this tool again.
- **Stop this tool** ends its token at once. A stopped tool cannot come back.

How the write-only links work: `create_entry` and `rotate_secret` return a
short-lived, single-use link (`/deposit/<ticket>`). The secret goes into that
link one time and never comes back in a tool result. The link is tied to the
token, the address, the action, the entry and its revision. A reused, ended,
stopped or no-longer-allowed link gets the same HTTP 410 and shows on Activity
as refused. If you turn a permission off while a link is still unused, that link
never works again, even if you turn the permission back on.

## 7. Activity

**Activity** (`/activity`) shows what tools did and what the hub said no to,
in plain words, such as "Connected a tool" or "A one-time link was refused".
It never shows a secret, a command's output or what a service sent back.

- **When**, **Who**, **Entry**, **What happened** and **Result**. Under each
  line, in small grey print, is the exact record (action, field, result,
  address).
- **Result:** green "Done", orange "Needs a look", red "Refused", or a faded
  "Turned off" when a permission was turned off.
- **Search** by tool or entry, a kind filter (what tools may do, private links
  for new secrets, changes made by tools, retirement requests, connected tools,
  use of entries, one-time links) and **Only what needs a look**, which keeps
  only orange and red rows.
- Pages of 25, 50 or 100 rows. On a phone each row is a small card.

## 8. Retirement requests

A tool with **Request retirement** can ask you to retire an entry. The request
waits in **Settings → Retirement requests** (`/retirement-requests`), and the
entry page shows it too.

- Each request shows which tool wants to retire which entry, why, when and from
  which address.
- **Retire entry** hides the entry from all tools. **Keep entry** changes
  nothing. Both take an optional note for yourself. Retiring does not cancel the
  password or key at the service.
- If the entry changed after the tool asked, or the tool was stopped, the page
  says so and asks if you still want to retire the entry. If something changes
  while the page is open, nothing is done and the page shows the new state.
- If you retire the entry yourself, the request closes on its own.
- The owner API is strict: `POST /api/v1/retirement-requests/<id>/approve` gives
  HTTP 409 if the entry or the tool's access changed after the request.

## 9. Settings

**Settings** (`/settings`) shows one topic at a time. The list on the left
shows the state of each topic; on a phone the list comes first.

- **Backup:** the nightly backup (on only when the install sets
  `GPH_BACKUP_HOST_DIR`; the website cannot choose a folder), the last good
  backup, the folder, the last error and the next time. **Back up now** makes
  one at once. If the folder does not look like the one used before, you
  confirm it first. Every page warns when the last good backup is older than
  48 hours. **Download encrypted backup** saves `giljo-aph-backup.gphbackup`
  (it may ask for your password again). **Restore backup** takes the file, the
  backup's password or recovery key and a clear yes; it locks the hub and ends
  every session. A wrong key or broken file leaves your data as it was. See
  [the quickstart](quickstart.md#automatic-backup).
- **Start of the hub:** **Open the vault by itself when the hub starts** (off by
  default) and the key-file path.
  - It shows what happened at the last start. An automatic opening shows on
    Activity as "Opened the hub", with "automatic start (key file)" in the
    small print.
  - On writes the key file (mode 0600). Off deletes it. A new path writes the
    new file and deletes the old one.
  - At start the hub reads only `GPH_KEY_FILE_PATH`. If you save another path,
    the page warns that a restart will not use it.
  - If the hub cannot write the file, or the path holds another file, you get a
    message and nothing changes. Links, folders and other special files are
    refused. If an old key file cannot be deleted, the page says so, because it
    can still open the hub.
  - If the hub stopped during a change, the page shows where a key file can
    still be. Save again to finish.
  - Anybody with both the key file and the data can open the hub. Keep the key
    file away from the data and the backups.
- **Password:** **Change password** (it may ask for your password again).
- **What agents are told:** the text every tool gets when it connects.
- **One-time links:** how long a link works (15 to 300 seconds, 60 by default),
  whether only the asking computer can open it (on by default), and **Show
  owner-only entries to agents in scope** (names and plain fields only, never
  the secret).
- **Limits:** how much a tool can ask for: links per minute, sign-ins per
  minute, size and time limits for service calls and server commands.
- **Certificate:** **Download local CA certificate** (`/settings/ca-certificate`)
  when the hub made its own CA. Trust it one time on each computer.
- **Retired entries** (`/settings/retired`): each retired entry with icon
  buttons to bring it back or delete it. **Delete for good**
  (`/entries/<id>/delete`) asks you to type the entry name and may ask for your
  password again. It removes the entry, its secret, its older versions, its
  one-time links and its place in each tool's list. It cannot be undone, and
  older backups still hold the entry.
- **Retirement requests:** see section 8.
- **Maintenance:** six texts for an agent you trust: backup, recovery,
  restart, upgrade, rollback and moving the hub.

## 10. Import from files

**Entries → Import from files** (`/import`) has three steps. The step bar stays
at the top.

1. **Choose files:** upload files, or open **Or read a folder on the hub
   computer** and type a folder mounted read-only. Choose **Preview import**.
   The hub only reads the files; it never changes or deletes them.
2. **Check:** one row per entry found, with its name, its type and **Skip**.
   Values are hidden: you see only the length and up to two characters at each
   end. **Hidden values, join, split** opens the hidden values, **Join into
   another entry**, **Save as retired**, and **Split into one entry for each
   field** (for "Other" entries with two or more fields). A file that was not
   read is named with the reason, for example "bigger than 1 MB". Nothing is
   saved until you choose **Save**.
3. **Done:** lists what was saved, saved as retired, skipped, and the files not
   read. Every imported entry starts with "No tools".

`.bak` files and `_retired` folders are proposed as retired, never as new active
entries.

## Check commands

```bash
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub
```

The owner-control tests (Playwright in a browser, plus a made-up MCP lifecycle
against a live server on this computer) are in `tests/test_website_grants.py`
and run with the full suite:

```bash
.venv/bin/pytest tests/test_website_grants.py
```

What that lifecycle proves: with all permissions off, all four maintenance
tools are refused; the owner turns two permissions on in the browser; the
allowed `update_entry_metadata` and `request_retirement` calls work over real
Streamable HTTP `/mcp` (the write-only `/deposit/<ticket>` path for
`create_entry` and `rotate_secret` is tested too); the owner turns
`update_entry_metadata` off and the very next call is refused with nothing
changed; the owner approves the retirement and the entry is retired; Activity
shows the trail with no secret value or raw token anywhere in the page or
address.
