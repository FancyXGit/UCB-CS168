import util

# Your program should send TTLs in the range [1, TRACEROUTE_MAX_TTL] inclusive.
# Technically IPv4 supports TTLs up to 255, but in practice this is excessive.
# Most traceroute implementations cap at approximately 30.  The unit tests
# assume you don't change this number.
TRACEROUTE_MAX_TTL = 30

# Cisco seems to have standardized on UDP ports [33434, 33464] for traceroute.
# While not a formal standard, it appears that some routers on the internet
# will only respond with time exceeeded ICMP messages to UDP packets send to
# those ports.  Ultimately, you can choose whatever port you like, but that
# range seems to give more interesting results.
TRACEROUTE_PORT_NUMBER = 33434  # Cisco traceroute port number.

# Sometimes packets on the internet get dropped.  PROBE_ATTEMPT_COUNT is the
# maximum number of times your traceroute function should attempt to probe a
# single router before giving up and moving on.
PROBE_ATTEMPT_COUNT = 3

class IPv4:
    # Each member below is a field from the IPv4 packet header.  They are
    # listed below in the order they appear in the packet.  All fields should
    # be stored in host byte order.
    #
    # You should only modify the __init__() method of this class.
    version: int
    header_len: int  # Note length in bytes, not the value in the packet.
    tos: int         # Also called DSCP and ECN bits (i.e. on wikipedia).
    length: int      # Total length of the packet.
    id: int
    flags: int
    frag_offset: int
    ttl: int
    proto: int
    cksum: int
    src: str
    dst: str

    def __init__(self, buffer: bytes):
        # 检查是否头部完整
        if len(buffer) < 20:
            raise ValueError(f'packet too short: {len(buffer)}')

        # 将bytes转化为string，存二进制
        # 例如bytes是b"\x45\x01"对应字符串"01000101 00000001"(注意字符串内空格不存在)
        # [* buffer]将buffer转为int列表
        # 括号里面是惰性迭代器，返回的列表是字符串列表，每一个字符串都是byte，例如取出第一个，bytes对应\x45，列表int，然后按照"08b"规则，补全0到8位，按2进制，转为字符串"01000101"
        b = "".join(format(byte, "08b") for byte in [* buffer])

        # 左闭右开
        # 对于大于1字节的数据，由于网络按照大端序存储，高位在前面，所以可以直接用int转，无需转端序
        self.version = int(b[0:4], 2)        # 4bit
        #存实际字节数，包里面存的是多少个4字节字
        self.header_len = int(b[4:8], 2) * 4 # 4bit
        self.tos = int(b[8:16], 2)           # 8bit
        self.length = int(b[16:32], 2)       # 16bit
        self.id = int(b[32:48], 2)           # 16bit
        self.flags = int(b[48:51], 2)        # 3bit
        self.frag_offset = int(b[51:64], 2)  # 13bit
        self.ttl = int(b[64:72], 2)          # 8bit
        self.proto = int(b[72:80], 2)        # 8bit
        self.cksum = int(b[80:96], 2)        # 16bit
        # 每8位拆成一个数组转为字符
        self.src = ".".join(str(int(b[i:i+8], 2)) for i in range(96, 128, 8))          # 32bit
        self.dst = ".".join(str(int(b[i:i+8], 2)) for i in range(128, 160, 8))         # 32bit

    def __str__(self) -> str:
        return f"IPv{self.version} (tos 0x{self.tos:x}, ttl {self.ttl}, " + \
            f"id {self.id}, flags 0x{self.flags:x}, " + \
            f"ofsset {self.frag_offset}, " + \
            f"proto {self.proto}, header_len {self.header_len}, " + \
            f"len {self.length}, cksum 0x{self.cksum:x}) " + \
            f"{self.src} > {self.dst}"


class ICMP:
    # Each member below is a field from the ICMP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    type: int
    code: int
    cksum: int

    def __init__(self, buffer: bytes):
        if len(buffer) < 4:
            raise ValueError(f'packet too short: {len(buffer)}')

        b = "".join(format(byte, "08b") for byte in [* buffer])

        self.type = int(b[0:8], 2)      # 8bit
        self.code = int(b[8:16], 2)     # 8bit
        self.cksum = int(b[16:32], 2)   # 16bit

    def __str__(self) -> str:
        return f"ICMP (type {self.type}, code {self.code}, " + \
            f"cksum 0x{self.cksum:x})"


class UDP:
    # Each member below is a field from the UDP header.  They are listed below
    # in the order they appear in the packet.  All fields should be stored in
    # host byte order.
    #
    # You should only modify the __init__() function of this class.
    src_port: int
    dst_port: int
    len: int
    cksum: int

    def __init__(self, buffer: bytes):
        if len(buffer) < 8:
            raise ValueError(f'packet too short: {len(buffer)}')
        
        b = "".join(format(byte, "08b") for byte in [* buffer])
        
        self.src_port = int(b[0:16], 2)     # 16bit
        self.dst_port = int(b[16:32], 2)    # 16bit
        self.len = int(b[32:48], 2)         # 16bit
        self.cksum = int(b[48:64], 2)       # 16bit

    def __str__(self) -> str:
        return f"UDP (src_port {self.src_port}, dst_port {self.dst_port}, " + \
            f"len {self.len}, cksum 0x{self.cksum:x})"


def add_list(res: list[list[str]], ip: str, index: int):
    """
    只加入不存在子列表中的IP地址
    """

    # 判断子列表是否有ip，没有则插入
    if ip not in res[index]:
        res[index].append(ip)

def check_response(buf :bytes, dest_ip: str, dest_port: int) -> bool:

    # 对 Test-B6: 检查是否是IPv4协议
    try:
        IPv4_header = IPv4(buf[:20])
    except (ValueError):
        return False

    IPv4_protocol = IPv4_header.proto
    ICMP_start = IPv4_header.header_len

    # 对 TEST-B4: IPv4的Protocol必须为1(ICMP)
    # 对 TEST-B7: 忽略无效的UDP包
    if IPv4_protocol != 1:
        return False

    # 对 TEST-B5: IPv4头部下面必须是有效的ICMP
    try:
        # 对 TEST-B8: 处理IPv4的Options
        ICMP_header = ICMP(buf[ICMP_start:])
    except (ValueError):
        return False

    ICMP_type = ICMP_header.type
    ICMP_code = ICMP_header.code

    # 对 TEST-B2: 忽略无效的ICMP类型，例如ping
    if ICMP_type != 3 and ICMP_type != 11:
        return False

    # 对 TEST-B3: ICMP错误类型为11(time exceeded)则错误代码必须为0(TTL Expired)
    if ICMP_type == 11 and ICMP_code != 0:
        return False

    # 到达主机之后检查code是否为3(Destination Port Unreachable)
    if ICMP_type == 3 and ICMP_code != 3:
        return False

    # 检查是否是本次的应答
    # 检查载荷的IPv4头部，在ICMP之后会附带复制一份我们发送的内容
    Payload_IPv4_start = ICMP_start + 8
    try:
        Payload_IPv4_header = IPv4(buf[Payload_IPv4_start:])
    except (ValueError):
        return False
    # 检查目的地地址
    if Payload_IPv4_header.dst != dest_ip:
        return False
    # 检查下面是UDP头部
    if Payload_IPv4_header.proto != 17:
        return False

    # 检查IPv4头部下面的UDP头部
    Payload_UDP_start = Payload_IPv4_start + Payload_IPv4_header.header_len
    try:
        Payload_UDP_header = UDP(buf[Payload_UDP_start:])
    except (ValueError):
        return False
    # 检查端口号
    # 每一轮发送时端口号不同，依照这个区分是不是当前的端口号
    if Payload_UDP_header.dst_port != dest_port:
        return False
    
    return True

def traceroute(sendsock: util.Socket, recvsock: util.Socket, ip: str) \
        -> list[list[str]]:
    """ Run traceroute and returns the discovered path.

    Calls util.print_result() on the result of each TTL's probes to show
    progress.

    Arguments:
    sendsock -- This is a UDP socket you will use to send traceroute probes.
    recvsock -- This is the socket on which you will receive ICMP responses.
    ip -- This is the IP address of the end host you will be tracerouting.

    Returns:
    A list of lists representing the routers discovered for each ttl that was
    probed.  The ith list contains all of the routers found with TTL probe of
    i+1.   The routers discovered in the ith list can be in any order.  If no
    routers were found, the ith list can be empty.  If `ip` is discovered, it
    should be included as the final element in the list.
    """

    payload = "YESSSSS"
    res : list[list[str]] = []
    end = False
    port = TRACEROUTE_PORT_NUMBER

    for ttl in range(1, TRACEROUTE_MAX_TTL + 1):
        res.append([])
        for try_send in range(PROBE_ATTEMPT_COUNT):
            # 发送
            sendsock.set_ttl(ttl)
            sendsock.sendto(payload.encode(), (ip, port))

            while recvsock.recv_select():
                buf, address = recvsock.recvfrom()

                # 不是TTL导致的忽略
                if not check_response(buf, ip, port):
                    continue

                # 看到目的地，标记在这之后停止
                if address[0] == ip:
                    end = True

                add_list(res, address[0], ttl - 1)
                break

            # 每次发送port都不一样，独立区分开
            port = port + 1

        # 本次ttl结束，打印
        util.print_result(res[ttl - 1], ttl)

        if end == True:
                break

    return res


if __name__ == '__main__':
    args = util.parse_args()
    ip_addr = util.gethostbyname(args.host)
    print(f"traceroute to {args.host} ({ip_addr})")
    traceroute(util.Socket.make_udp(), util.Socket.make_icmp(), ip_addr)
