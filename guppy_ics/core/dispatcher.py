from guppy_ics.core.sessions import context


class ProtocolDispatcher:
    def __init__(self, plugins):
        self.plugins = plugins

    def dispatch(self, packet, state):
        state.packet_number += 1
        state.network_context = context(packet)
        state.packet_time = float(getattr(packet, "time", 0))
        if (getattr(packet, "wirelen", None) or 0) > len(packet):
            state.coverage.add("truncated_packet")
        for plugin in self.plugins:
            if plugin.match(packet):
                plugin.process(packet, state)
