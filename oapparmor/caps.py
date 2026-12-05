from .common import *  # noqa: F401,F403


for _cid, (_g, _lst) in _CAP_GROUPS.items():
    _ALL_CAPS.update(_lst)


_ALL_CAPS.update({"net_bind_service", "net_broadcast", "ipc_lock", "sys_pacct"})
