# Federated Search Language

`from <source>, ... <search terms> | <command> | <command>`

This is not SQL, SPL, or KQL. The time range is never part of the query: set the time parameters of the tool.

## Sources

- `from store.source` names a source. Every query needs `from`.
- Several sources, with commas, must all have the same `ocsf_class`. A source without one can only be searched alone.
- `from *` searches every source that has an `ocsf_class`, up to 20. It needs an `observable:` term.

## Fields

Use the names from `list_data_source_fields`. A source with an `ocsf_class` also takes these common names, which are the
same in every source, but it can lack some of them: `time`, `severity`, `message`, `device.hostname`, `device.ip`,
`actor.user.name`, `user.name`, `actor.process.name`, `process.name`, `process.cmd_line`, `file.name`, `file.path`,
`file.hash.sha256`, `src_endpoint.ip`, `dst_endpoint.ip`, `dst_endpoint.hostname`, and `dst_endpoint.port`.

## Search terms

Terms side by side must all match. Don't write `and` or `or` between them.

- `*` matches everything. `ransomware`, `"encoded command"`, and `err*` look for text.
- Compare with `=`, `!=`, `>`, `>=`, `<`, and `<=`, as in `severity_id >= 4`.
- `*` in a value is a wildcard: `device.hostname = "FIN-*"`. `field = *` means that the field has a value.
- `field like "text"` finds a part of a value.
- `field in ("a", "b")` takes up to 100 values.
- `field is null` and `field is not null`.
- An IP address field takes a range: `src_endpoint.ip = "10.0.0.0/8"`.
- `observable:<kind>` looks in every field of a kind: `host`, `ip`, `user`, `email`, or `cloud_account`. It takes `=`,
  `!=`, and `in`.

Put double quotes around a value that has spaces or punctuation.

`=` and `in` depend on upper and lower case, and a source can store `HIGH` where results show `High`. Before you
conclude that there are no matches, try the other cases: `severity in ("High", "HIGH", "high")`.

## Commands

Use them in this order.

- `| where` takes `and`, `or`, `not`, and parentheses. It must come before `stats`.
- `| stats count by field` counts rows. The functions are `count`, `count(distinct f)`, `sum(f)`, `avg(f)`, `min(f)`,
  `max(f)`, `median(f)`, and `percentile(f, 95)`. Name a result with `as`. Use `stats` once.
- `bin(time, 1h)` after `by` groups by time, with `m`, `h`, `d`, or `w`.
- `| sort -field` sorts from high to low, and `| sort field` from low to high.
- `| head 10` keeps the first 10 rows.
- `| fields a, b` keeps only these columns.

## Examples

These source and field names are examples. Use the names from the other tools.

```
from edr.processes process.name = "powershell.exe" | fields time, device.hostname, process.cmd_line | sort -time | head 20
from idp.signins | where status = "Failure" and not user.name like "svc_" | stats count by user.name | sort -count | head 10
from * observable:ip = "203.0.113.7" | stats count by _store as store, _datasource as source
from edr.processes | stats count as events by bin(time, 1h) as hour
```
