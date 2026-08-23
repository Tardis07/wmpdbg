RADIUM_KEYS = ("LoadStartHookOffset", "SceneGateOffset", "SceneChain", "CDPFilterHookOffset")


def _present(entry, key):
    value = entry.get(key)
    return not (value is None or value == "" or value == [])


def _entry(config, osname, build):
    block = ((config or {}).get("radium") or {}).get(osname) or {}
    found = block.get(str(build))
    return found if isinstance(found, dict) else None


def _load(config, build, osname):
    if not build:
        raise RuntimeError(f"cannot detect the WeChatAppEx build; set radium.{osname}.<build> in config.json")
    found = _entry(config, osname, build)
    absent = [k for k in RADIUM_KEYS if not (found and _present(found, k))]
    if absent:
        raise RuntimeError(f"config.json is missing radium.{osname}.{build} fields: {', '.join(absent)}")
    return {**found, "__build": build}


def load_mac(config, build):
    return _load(config, build, "macos")


def load_windows(config, build):
    return _load(config, build, "windows")


def load_linux(config, build):
    return _load(config, build, "linux")
