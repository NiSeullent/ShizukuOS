# Widgets (interface version 1)

SHZWIDGT.EXE (`shell/crates/widgets`) shows widgets on the desktop and in a panel
(Win+W, or a three finger swipe in from the right edge in tablet mode). Another
program can supply widgets of its own. It runs as a separate process: nothing of
it is loaded into the shell or into SHZWIDGT.

## Manifest

A file `*.widget` in `C:\SHZ\WIDGETS` or in `%APPDATA%\macRust\widgets`, at most
4 KiB, `key = value` lines:

    widget = 1
    id = sample.uptime              (letters, digits, . - _ ; at most 64)
    name = 가동 시간 (예제)
    exe = C:\SHZ\SYS64\SHZUPTIM.EXE  (a full path on a drive)
    sizes = s,m                     (s 170x170, m 356x170, l 356x356; default all)

The program is started only when the person has put its widget on the desktop or
in the panel, with no arguments. It is stopped when the widget is removed.

## Protocol

UTF-8 lines on standard input and output. Lines longer than 512 bytes are
dropped. The provider writes `shzwidget 1` first, then one frame whenever its
content changes:

    begin
    title <text>
    big <text>                 a large value
    line <text>
    bar <0..100> <label>
    button <id> <label>        id: printable ASCII, at most 32
    end

At most 16 rows; texts are cut at 120 characters; control characters are
removed; unknown words are ignored (room for later versions). Rows that do not
fit the widget's size are not drawn.

SHZWIDGT writes to the provider: `hello 1` at the start, `click <id>` when a
button is tapped, and `quit` before it closes the pipe. The provider should also
exit when its input ends.

A provider that exits is restarted after five seconds, three times at most.

## Sample

`shell/crates/widgets/src/bin/uptime.rs` (SHZUPTIM.EXE) with
`shell/widgets/uptime.widget`.

## Built-in widgets and their sources

| Widget | Data |
| --- | --- |
| 시계, 세계 시계, 달력 | system time; daylight saving rules for the listed cities |
| 시스템 사용량, 저장 공간 | GetSystemTimes, GlobalMemoryStatusEx, GetDiskFreeSpaceExW |
| 배터리 | GetSystemPowerStatus (ShizukuOS reports unknown today, the widget says so) |
| 음악 | the music app's window; buttons send WM_APPCOMMAND |
| 사진 | %USERPROFILE%\Pictures, else C:\SHZ\WALL; JPEG and PNG |
| 메모, 할 일 | %APPDATA%\macRust\notes.txt and reminders.txt |
| 빠른 실행 | installed programs; `widgets.launch` in settings.txt chooses |
| 날씨 | Open-Meteo (no key, non-commercial use, CC BY 4.0). Off until the person turns it on; only the chosen city's coordinates are sent |

The layout is remembered in `%APPDATA%\macRust\widgets.txt`, written to a new
file and renamed over the old one.
