"""
Your awesome Distance Vector router for CS 168

Based on skeleton code by:
  MurphyMc, zhangwen0411, lab352
"""

import sim.api as apiP
from cs168.dv import (
    RoutePacket,
    Table,
    TableEntry,
    DVRouterBase,
    Ports,
    FOREVER,
    INFINITY,
)


class DVRouter(DVRouterBase):

    # A route should time out after this interval
    ROUTE_TTL = 15

    # -----------------------------------------------
    # At most one of these should ever be on at once
    SPLIT_HORIZON = True
    POISON_REVERSE = False
    # -----------------------------------------------

    # Determines if you send poison for expired routes
    POISON_EXPIRED = False

    # Determines if you send updates when a link comes up
    SEND_ON_LINK_UP = False

    # Determines if you send poison when a link goes down
    POISON_ON_LINK_DOWN = False

    def __init__(self):
        """
        Called when the instance is initialized.
        DO NOT remove any existing code from this method.
        However, feel free to add to it for memory purposes in the final stage!
        """
        assert not (
            self.SPLIT_HORIZON and self.POISON_REVERSE
        ), "Split horizon and poison reverse can't both be on"

        self.start_timer()  # Starts signaling the timer at correct rate.

        # Contains all current ports and their latencies.
        # See the write-up for documentation.
        self.ports = Ports()

        # This is the table that contains all current routes
        self.table = Table()
        self.table.owner = self

        ##### Begin Stage 10A #####

        # 一个字典，键是port，值是另一个字典，键是目的地dst，值是最近通过该端口发送的entry
        self.history = {}
        for port in self.ports.get_all_ports():
            self.history[port] = {}

        ##### End Stage 10A #####

    def add_static_route(self, host, port):
        """
        Adds a static route to this router's table.

        Called automatically by the framework whenever a host is connected
        to this router.

        :param host: the host.
        :param port: the port that the host is attached to.
        :returns: nothing.
        """
        # `port` should have been added to `peer_tables` by `handle_link_up`
        # when the link came up.
        assert port in self.ports.get_all_ports(), "Link should be up, but is not."

        ##### Begin Stage 1 #####

        self.table[host] = TableEntry(dst=host, port=port, latency=self.ports.get_latency(port), expire_time=FOREVER)

        ##### End Stage 1 #####

    def handle_data_packet(self, packet, in_port):
        """
        Called when a data packet arrives at this router.

        You may want to forward the packet, drop the packet, etc. here.

        :param packet: the packet that arrived.
        :param in_port: the port from which the packet arrived.
        :return: nothing.
        """
        
        ##### Begin Stage 2 #####

        if packet.dst in self.table:
            entry : TableEntry = self.table[packet.dst]
            if entry.latency < INFINITY:
                self.send(packet, port=entry.port)

        ##### End Stage 2 #####

    @staticmethod
    def is_same_entry(entry1: TableEntry, entry2: TableEntry) -> bool:
        """
        只比较port, dst和latency，不比较ttl
        """
        return entry1.port == entry2.port and entry1.dst == entry2.dst and entry1.latency == entry2.latency

    def is_same_content(self, port, content: TableEntry, dst) -> bool:
        entry = self.history[port].get(dst)

        if entry is not None and self.is_same_entry(entry, content):
            return True

        return False


    def send_routes(self, force=False, single_port=None):
        """
        Send route advertisements for all routes in the table.

        :param force: if True, advertises ALL routes in the table;
                      otherwise, advertises only those routes that have
                      changed since the last advertisement.
               single_port: if not None, sends updates only to that port; to
                            be used in conjunction with handle_link_up.
        :return: nothing.
        """
        
        ##### Begin Stages 3, 6, 7, 8, 10 #####

        entry: TableEntry
        for dst, entry in self.table.items():
            base_latency = min(entry.latency, INFINITY)

            if single_port != None and entry.port != single_port:
                continue

            for port in self.ports.get_all_ports():
                send_latency = base_latency
                if port == entry.port:
                    if self.SPLIT_HORIZON:
                        continue
                    elif self.POISON_REVERSE:
                        send_latency = INFINITY
                new_entry = TableEntry(port=port, dst=dst, latency=send_latency, expire_time=0)
                if not force and self.is_same_content(port=port, content=new_entry, dst=dst):
                    continue
                self.send_route(port=port, dst=dst, latency=send_latency)
                self.history[port][dst] = new_entry
                
        ##### End Stages 3, 6, 7, 8, 10 #####

    def expire_routes(self):
        """
        Clears out expired routes from table.
        accordingly.
        """
        
        ##### Begin Stages 5, 9 #####

        entry: TableEntry

        for host, entry in list(self.table.items()):    # list复制副本防止RuntimeError: dictionary changed size during iteration
            if apiP.current_time() > entry.expire_time:
                if self.POISON_EXPIRED:
                    self.table[host] = TableEntry(dst=host, port=entry.port, latency=INFINITY, expire_time=apiP.current_time()+self.ROUTE_TTL)
                else:
                    self.table.pop(host)

        ##### End Stages 5, 9 #####

    def handle_route_advertisement(self, route_dst, route_latency, port):
        """
        Called when the router receives a route advertisement from a neighbor.

        :param route_dst: the destination of the advertised route.
        :param route_latency: latency from the neighbor to the destination.
        :param port: the port that the advertisement arrived on.
        :return: nothing.
        """
        
        ##### Begin Stages 4, 10 #####

        latency_sum = route_latency+self.ports.get_latency(port)
        entry = self.table.get(route_dst)

        if entry is None or port == entry.port or latency_sum < entry.latency:
            self.table[route_dst] = TableEntry(dst=route_dst, port=port, latency=latency_sum, expire_time=apiP.current_time()+self.ROUTE_TTL)
            self.send_routes(force=False)


        ##### End Stages 4, 10 #####

    def handle_link_up(self, port, latency):
        """
        Called by the framework when a link attached to this router goes up.

        :param port: the port that the link is attached to.
        :param latency: the link latency.
        :returns: nothing.
        """
        self.ports.add_port(port, latency)

        ##### Begin Stage 10B #####

        self.history[port] = {}
        if self.SEND_ON_LINK_UP:
            self.send_routes(False, port)

        ##### End Stage 10B #####

    def handle_link_down(self, port):
        """
        Called by the framework when a link attached to this router goes down.

        :param port: the port number used by the link.
        :returns: nothing.
        """
        self.ports.remove_port(port)

        ##### Begin Stage 10B #####

        self.history.pop(port, None)

        
        for host, entry in list(self.table.items()):
            if entry.port == port:
                if self.POISON_ON_LINK_DOWN:
                    self.table[host] = TableEntry(port=port, dst=entry.dst, latency=INFINITY, expire_time=apiP.current_time()+self.ROUTE_TTL)
                    self.send_routes(False, port)
                else:
                    self.table.pop(host)
            
        ##### End Stage 10B #####

    # Feel free to add any helper methods!
