# Log Triage

Finds signs of an attack in SSH and web server logs, and says what to do about each one. It runs entirely in the browser, so the logs never leave your computer.

![The dashboard showing nine alerts from the sample logs](docs/screenshot.png)

## Try it

**[Open the live demo](https://rabin90210.github.io/log-triage/)**, or download the repository and open `index.html`. There is nothing to install. It starts with made-up sample logs; choose **Open log files** or drag files onto the page to use your own.

### Test files

The `samples` folder has small logs to try. All of them are made up.

| File | What you should see |
|---|---|
| `test-quiet-day.log` | No alerts |
| `test-root-login.log` | An attacker guesses the root password: three alerts |
| `test-web-attack.log` | Two addresses attack a website: two alerts |

You can also edit these files in a text editor and open them again to see how the alerts change.

## What it detects

| Alert | Fires when | Severity | MITRE ATT&CK |
|---|---|---|---|
| Login succeeded after repeated failures | An address fails 5 times in 10 minutes, then gets in during the attack or within 30 minutes of it | Critical | T1078 |
| SSH brute force | An address fails 5 times in 10 minutes | Medium, or high from 20 failures | T1110.001 |
| Password spraying | An address tries 5 different usernames in 10 minutes | High | T1110.003 |
| Web attack attempt | A request contains SQL injection, path traversal, cross-site scripting, command injection or Log4Shell patterns | Medium, or high if the server answered with success | T1190 |
| Web content scanning | An address asks for 15 different missing pages in 5 minutes | Medium | T1595.003 |
| Direct root login | Someone logs in as `root` | High | T1078.003 |
| Root login attempt | An address tries to log in as `root` and fails | Low | T1110 |
| Login outside working hours | A successful login between 22:00 and 06:00 | Low | T1078 |

The main thresholds can be changed under **Detection settings**. Alerts can be exported as CSV.

## Supported logs

- OpenSSH logins from `auth.log` or `secure`, with classic (`Dec 22 02:11:03`) or ISO timestamps
- Apache and Nginx access logs in common or combined format

Lines in other formats are skipped, and the page says how many.

## How it works

1. `src/parsers.js` turns each log line into an event with a time, address, user and result.
2. `src/detections.js` runs the rules. Most use a sliding time window: it moves through the events in order and checks how many fall inside. Overlapping windows are merged, so one attack gives one alert.
3. `src/app.js` draws the page.

## Security decisions

Attackers control parts of a log, such as usernames and web addresses, so the log itself is treated as untrusted input.

- **Cross-site scripting:** log text is only added with `textContent`, never `innerHTML`.
- **No uploads:** a Content Security Policy with `connect-src 'none'` makes the browser block background requests from the page.
- **Log injection:** a username can contain a fake address such as `x from 10.0.0.1 port 1`. The parser reads the address from the end of the line, which the SSH server writes itself.
- **Spreadsheet formulas:** exported cells starting with `=`, `+`, `-` or `@` are made harmless.
- **No dependencies:** there are no third-party packages to keep patched.

## Limitations

- It analyses saved files. It does not watch a live server.
- Web attacks are found by pattern matching, so a well-disguised attack can be missed and an odd but harmless request can be flagged.
- Request bodies are not in access logs, so attacks sent in form data are not visible.
- Times are shown as written in the log. Files from servers in different time zones will not line up.
- Files are limited to 50 MB in total.

## Development

Needs Node.js 20 or later.

```bash
npm test          # run the tests
npm run samples   # rebuild the sample logs
```

## License

MIT
