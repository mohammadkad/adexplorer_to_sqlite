# adexplorer_to_sqlite

Convert a Sysinternals **AD Explorer** snapshot (`.dat`) into a **SQLite** database containing all users and computers with every attribute stored in the snapshot.

- Pure Python 3 standard library, no dependencies
- Reads the snapshot with `mmap`, so large files are handled efficiently
- Works offline: no connection to Active Directory is needed

## Requirements

- Python 3.8 or newer

## Creating a snapshot

In AD Explorer: **File > Create Snapshot...**, choose a filename, and save. The resulting `.dat` file is the input for this tool.

## Usage

```
python adexplorer_to_sqlite.py snapshot.dat -o ad.sqlite
```

| Option | Description |
|---|---|
| `snapshot` | Path to the AD Explorer `.dat` file (required) |
| `-o`, `--output` | Output SQLite file (default: `adexplorer.sqlite`). An existing file is overwritten. |
| `--skip-security-descriptors` | Omit `nTSecurityDescriptor` blobs. Makes the database much smaller. |
| `-v`, `--verbose` | Print progress information |

## Output schema

| Table | Contents |
|---|---|
| `users` | One row per user object. One column per attribute that occurs on at least one user. |
| `computers` | One row per computer object. One column per attribute that occurs on at least one computer. |
| `attributes` | Name, ADSI type and schema DN of every attribute defined in the snapshot. |
| `snapshot` | Key/value metadata: source file, server, description, snapshot time, object counts. |

Computer accounts also carry the `user` object class in AD. They are written to `computers` only, not to `users`.

Both main tables have an `_id` integer primary key, plus indexes on `distinguishedName` and `sAMAccountName` when those columns exist.

### How values are stored

| AD data | SQLite value |
|---|---|
| Single-valued string, integer, boolean | Plain TEXT / INTEGER (booleans as 0/1) |
| Multi-valued attribute (e.g. `memberOf`, `objectClass`) | JSON array as TEXT |
| `objectSid`, `sIDHistory` | Readable SID string, e.g. `S-1-5-21-...-1105` |
| `*GUID` attributes | Readable GUID string |
| UTC time (e.g. `whenCreated`) | ISO 8601 text |
| Other binary data | BLOB (hex strings inside JSON arrays when multi-valued) |
| FILETIME attributes | Raw integer, plus an extra `<name>_dt` column with the ISO 8601 date |

FILETIME attributes with a `_dt` column: `lastLogon`, `lastLogonTimestamp`, `pwdLastSet`, `accountExpires`, `badPasswordTime`, `lockoutTime`, `lastLogoff`. Values of `0` or `0x7FFFFFFFFFFFFFFF` (never) become `NULL` in the `_dt` column.

Column names match the AD attribute names, including hyphens (e.g. `msDS-SupportedEncryptionTypes`), so quote them in SQL: `"msDS-SupportedEncryptionTypes"`.

## Example queries

Enabled user accounts and their last password change:

```sql
SELECT sAMAccountName, pwdLastSet_dt
FROM users
WHERE userAccountControl & 2 = 0;
```

Computers and their operating systems:

```sql
SELECT sAMAccountName, dNSHostName, operatingSystem, operatingSystemVersion
FROM computers
ORDER BY operatingSystem;
```

Group memberships of one user (unpacking the JSON array):

```sql
SELECT j.value AS member_of
FROM users u, json_each(u.memberOf) j
WHERE u.sAMAccountName = 'alice';
```

Users with no recent logon (older than one year):

```sql
SELECT sAMAccountName, lastLogonTimestamp_dt
FROM users
WHERE lastLogonTimestamp_dt < date('now', '-1 year');
```

Note: `json_each()` only works on multi-valued attributes. A user with a single group has a plain string in `memberOf`, not a JSON array. Use `CASE WHEN json_valid(memberOf) THEN ... END` if you need to handle both.

## Limitations

- Only objects whose `objectClass` includes `user` or `computer` are exported. Groups, OUs, and other objects are skipped.
- SQLite's default limit is 2000 columns per table. A normal snapshot stays well under this; the tool warns if a table gets close.
- Attributes of an unrecognized ADSI type are logged as a warning and left empty.
- The parser follows the layout documented by the open-source [ADExplorerSnapshot.py](https://github.com/c3c/ADExplorerSnapshot.py) project. If you get an `Invalid metadata offset` error, the snapshot may come from an AD Explorer version with a different layout.

## Security note

Snapshots and the resulting database can contain sensitive information about your directory, such as account names, SIDs, password-change dates, and (unless you use `--skip-security-descriptors`) security descriptors. Store and share them accordingly, and only analyze environments you are authorized to review.


## Author 

Mohammad Kadkhodaei