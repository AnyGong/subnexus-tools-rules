"""Pure protocol conversion: one Clash proxy dict in, one client-format
outbound/line out. No naming, grouping, config reading or file output --
those belong to proxy/naming.py, proxy/groups.py and proxy/outputs.py.

Both modules expose the same two entry points:
    parse_clash_yaml(text) -> list[proxy dict]
    convert_proxy(name, proxy) -> outbound | line | None
"""
