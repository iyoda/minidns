/*
 * minidns — ミニマル権威DNSサーバー
 *
 * 学習用。A / AAAA / CNAME レコードに対応。
 * ゾーンデータはコード内にハードコード。
 * 外部ライブラリ不使用、POSIX標準のみ。
 *
 * 使い方:  ./minidns 5053
 * テスト:  dig @127.0.0.1 -p 5053 example.com A
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>    /* strcasecmp */
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* ───────── 定数 ───────── */

#define DNS_MAX_MSG    512   /* RFC 1035 UDP最大サイズ */
#define DNS_HEADER_LEN 12
#define DNS_MAX_NAME   254

/* TYPE */
#define TYPE_A     1
#define TYPE_AAAA  28
#define TYPE_CNAME 5

/* CLASS */
#define CLASS_IN   1

/* RCODE */
#define RCODE_NOERROR  0
#define RCODE_FORMERR  1
#define RCODE_NOTIMP   4
#define RCODE_NXDOMAIN 3

/* フラグビット */
#define FLAG_QR  (1 << 15)   /* 応答 */
#define FLAG_AA  (1 << 10)   /* 権威あり */
#define FLAG_RD  (1 << 8)    /* 再帰要求 */
#define FLAG_RA  (1 << 7)    /* 再帰可能 */

/* ───────── データ構造 ───────── */

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} __attribute__((packed)) dns_header_t;

typedef struct {
    char     qname[DNS_MAX_NAME];
    uint16_t qtype;
    uint16_t qclass;
} dns_question_t;

typedef struct {
    const char *name;
    uint16_t    type;
    uint16_t    klass;   /* "class" はC予約語 */
    uint32_t    ttl;
    const char *rdata;
} zone_record_t;

/* ───────── ゾーンデータ ───────── */

static const zone_record_t zone_records[] = {
    { "example.com",      TYPE_A,     CLASS_IN, 3600, "93.184.216.34" },
    { "www.example.com",  TYPE_CNAME, CLASS_IN, 3600, "example.com"   },
    { "mail.example.com", TYPE_A,     CLASS_IN, 3600, "93.184.216.35" },
    { "example.com",      TYPE_AAAA,  CLASS_IN, 3600,
      "2606:2800:220:1:248:1893:25c8:1946" },
    { "blog.example.com", TYPE_CNAME, CLASS_IN, 3600, "example.com"   },
};

static const size_t zone_records_count =
    sizeof(zone_records) / sizeof(zone_records[0]);

/* ───────── ユーティリティ ───────── */

static const char *type_str(uint16_t t)
{
    switch (t) {
    case TYPE_A:     return "A";
    case TYPE_AAAA:  return "AAAA";
    case TYPE_CNAME: return "CNAME";
    default:         return "?";
    }
}

/* ───────── dns_name_to_text ─────────
 * ワイヤ形式 → テキスト ("example.com")
 * 圧縮ポインタ (0xC0 xx) にも対応。
 * 戻り値: 0=成功, -1=エラー
 * *consumed に「元バッファで消費したバイト数」を返す。
 */
static int dns_name_to_text(const uint8_t *buf, size_t buf_len,
                            size_t offset,
                            char *out, size_t out_size,
                            size_t *consumed)
{
    size_t out_pos = 0;
    size_t orig_offset = offset;
    bool   jumped = false;
    size_t first_jump_consumed = 0;
    int    max_jumps = 30;   /* 無限ループ防止 */

    while (offset < buf_len) {
        uint8_t len = buf[offset];

        if (len == 0) {
            /* ルートラベル終端 */
            if (!jumped)
                first_jump_consumed = offset - orig_offset + 1;
            break;
        }

        /* 圧縮ポインタ? */
        if ((len & 0xC0) == 0xC0) {
            if (offset + 1 >= buf_len) return -1;
            if (!jumped)
                first_jump_consumed = offset - orig_offset + 2;
            uint16_t ptr = ((len & 0x3F) << 8) | buf[offset + 1];
            offset = ptr;
            jumped = true;
            if (--max_jumps <= 0) return -1;
            continue;
        }

        /* 通常ラベル */
        offset++;
        if (offset + len > buf_len) return -1;

        if (out_pos > 0) {
            if (out_pos + 1 >= out_size) return -1;
            out[out_pos++] = '.';
        }
        if (out_pos + len >= out_size) return -1;
        memcpy(out + out_pos, buf + offset, len);
        out_pos += len;
        offset  += len;
    }

    out[out_pos] = '\0';
    *consumed = jumped ? first_jump_consumed
                       : (offset - orig_offset + 1);
    return 0;
}

/* ───────── dns_name_to_wire ─────────
 * テキスト ("example.com") → ワイヤ形式 (\x07example\x03com\x00)
 * 戻り値: 書き込んだバイト数, -1=エラー
 */
static int dns_name_to_wire(const char *name, uint8_t *buf, size_t buf_size)
{
    size_t pos = 0;
    const char *p = name;

    while (*p) {
        const char *dot = strchr(p, '.');
        size_t label_len = dot ? (size_t)(dot - p) : strlen(p);

        if (label_len == 0 || label_len > 63) return -1;
        if (pos + 1 + label_len >= buf_size) return -1;

        buf[pos++] = (uint8_t)label_len;
        memcpy(buf + pos, p, label_len);
        pos += label_len;

        p += label_len;
        if (*p == '.') p++;
    }

    if (pos + 1 > buf_size) return -1;
    buf[pos++] = 0;   /* ルートラベル */
    return (int)pos;
}

/* ───────── parse_question ─────────
 * 質問セクションを1つパースする。
 * 戻り値: 0=成功, -1=エラー
 * *consumed に消費バイト数を返す。
 */
static int parse_question(const uint8_t *buf, size_t buf_len,
                          size_t offset,
                          dns_question_t *q, size_t *consumed)
{
    size_t name_consumed = 0;
    if (dns_name_to_text(buf, buf_len, offset,
                         q->qname, sizeof(q->qname),
                         &name_consumed) < 0)
        return -1;

    size_t after_name = offset + name_consumed;
    if (after_name + 4 > buf_len) return -1;

    q->qtype  = ntohs(*(const uint16_t *)(buf + after_name));
    q->qclass = ntohs(*(const uint16_t *)(buf + after_name + 2));
    *consumed = name_consumed + 4;
    return 0;
}

/* ───────── ゾーン検索 ───────── */

/* 名前と型が一致する最初のレコードを返す。なければ NULL。 */
static const zone_record_t *zone_lookup(const char *name, uint16_t type)
{
    for (size_t i = 0; i < zone_records_count; i++) {
        if (strcasecmp(zone_records[i].name, name) == 0 &&
            zone_records[i].type == type)
            return &zone_records[i];
    }
    return NULL;
}

/* 名前がゾーンに存在するか (型は問わない) */
static bool zone_name_exists(const char *name)
{
    for (size_t i = 0; i < zone_records_count; i++) {
        if (strcasecmp(zone_records[i].name, name) == 0)
            return true;
    }
    return false;
}

/* ───────── RDATA エンコーダ ───────── */

/* A レコード: IPv4文字列 → 4バイト。戻り値: 4 or -1 */
static int encode_a_rdata(const char *ip_str, uint8_t *buf)
{
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1) return -1;
    memcpy(buf, &addr, 4);
    return 4;
}

/* AAAA レコード: IPv6文字列 → 16バイト。戻り値: 16 or -1 */
static int encode_aaaa_rdata(const char *ip_str, uint8_t *buf)
{
    struct in6_addr addr;
    if (inet_pton(AF_INET6, ip_str, &addr) != 1) return -1;
    memcpy(buf, &addr, 16);
    return 16;
}

/* CNAME レコード: ドメイン名 → ワイヤ形式。戻り値: バイト数 or -1 */
static int encode_cname_rdata(const char *name, uint8_t *buf, size_t buf_size)
{
    return dns_name_to_wire(name, buf, buf_size);
}

/* ───────── write_rr ─────────
 * リソースレコードを buf+offset に書き込む。
 * 戻り値: 書き込んだ合計バイト数, -1=エラー
 */
static int write_rr(uint8_t *buf, size_t buf_size, size_t offset,
                    const zone_record_t *rec)
{
    size_t pos = offset;

    /* NAME (ワイヤ形式) */
    int name_len = dns_name_to_wire(rec->name, buf + pos, buf_size - pos);
    if (name_len < 0) return -1;
    pos += (size_t)name_len;

    /* TYPE (2) + CLASS (2) + TTL (4) + RDLENGTH (2) = 10 */
    if (pos + 10 > buf_size) return -1;

    *(uint16_t *)(buf + pos) = htons(rec->type);   pos += 2;
    *(uint16_t *)(buf + pos) = htons(rec->klass);  pos += 2;
    *(uint32_t *)(buf + pos) = htonl(rec->ttl);    pos += 4;

    /* RDLENGTH の位置を記録し、あとで埋める */
    size_t rdlen_pos = pos;
    pos += 2;

    /* RDATA */
    int rdata_len = -1;
    switch (rec->type) {
    case TYPE_A:
        rdata_len = encode_a_rdata(rec->rdata, buf + pos);
        break;
    case TYPE_AAAA:
        rdata_len = encode_aaaa_rdata(rec->rdata, buf + pos);
        break;
    case TYPE_CNAME:
        rdata_len = encode_cname_rdata(rec->rdata, buf + pos, buf_size - pos);
        break;
    }
    if (rdata_len < 0) return -1;

    *(uint16_t *)(buf + rdlen_pos) = htons((uint16_t)rdata_len);
    pos += (size_t)rdata_len;

    return (int)(pos - offset);
}

/* ───────── build_response ─────────
 * レスポンスパケットを構築する。
 * 戻り値: レスポンス長, -1=エラー
 */
static int build_response(const uint8_t *req, size_t req_len,
                          const dns_question_t *question,
                          uint8_t *resp, size_t resp_size)
{
    if (req_len < DNS_HEADER_LEN || resp_size < DNS_HEADER_LEN)
        return -1;

    /* ヘッダーコピー */
    memcpy(resp, req, DNS_HEADER_LEN);
    dns_header_t *hdr = (dns_header_t *)resp;

    uint16_t flags = ntohs(hdr->flags);
    flags |= FLAG_QR | FLAG_AA;        /* QR=1, AA=1 */
    flags &= ~(0x000F);                /* RCODE クリア */

    /* 質問セクションをコピー (ヘッダー直後〜質問終了) */
    size_t q_consumed = 0;
    {
        dns_question_t tmp;
        if (parse_question(req, req_len, DNS_HEADER_LEN, &tmp, &q_consumed) < 0) {
            flags |= RCODE_FORMERR;
            hdr->flags   = htons(flags);
            hdr->ancount = 0;
            hdr->nscount = 0;
            hdr->arcount = 0;
            return DNS_HEADER_LEN;
        }
    }

    size_t q_section_len = q_consumed;
    if (DNS_HEADER_LEN + q_section_len > resp_size) return -1;
    memcpy(resp + DNS_HEADER_LEN, req + DNS_HEADER_LEN, q_section_len);
    size_t pos = DNS_HEADER_LEN + q_section_len;

    /* ゾーン検索 */
    const zone_record_t *rec = zone_lookup(question->qname, question->qtype);
    uint16_t ancount = 0;

    if (rec) {
        int rr_len = write_rr(resp, resp_size, pos, rec);
        if (rr_len > 0) {
            pos += (size_t)rr_len;
            ancount = 1;
        }
        flags |= RCODE_NOERROR;
    } else if (!zone_name_exists(question->qname)) {
        flags |= RCODE_NXDOMAIN;
    } else {
        /* 名前は存在するが型がない → NOERROR, ANCOUNT=0 */
        flags |= RCODE_NOERROR;
    }

    hdr->flags   = htons(flags);
    hdr->qdcount = htons(1);
    hdr->ancount = htons(ancount);
    hdr->nscount = 0;
    hdr->arcount = 0;

    return (int)pos;
}

/* ───────── log_query ───────── */

static void log_query(const struct sockaddr_in *client,
                      const dns_question_t *q)
{
    char addr_buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &client->sin_addr, addr_buf, sizeof(addr_buf));
    printf("[query] %s:%d  %s %s\n",
           addr_buf, ntohs(client->sin_port),
           q->qname, type_str(q->qtype));
}

/* ───────── handle_query ─────────
 * 戻り値: レスポンス長, 0=無視, -1=エラー
 */
static int handle_query(const uint8_t *req, size_t req_len,
                        uint8_t *resp, size_t resp_size)
{
    /* 長さ不足 → 無視 */
    if (req_len < DNS_HEADER_LEN) return 0;

    const dns_header_t *hdr = (const dns_header_t *)req;
    uint16_t flags = ntohs(hdr->flags);

    /* QR=1 (レスポンス) → 無視 */
    if (flags & FLAG_QR) return 0;

    /* OPCODE != 0 → NOTIMP を返す */
    uint8_t opcode = (flags >> 11) & 0x0F;
    if (opcode != 0) {
        memcpy(resp, req, DNS_HEADER_LEN < req_len ? DNS_HEADER_LEN : req_len);
        dns_header_t *rhdr = (dns_header_t *)resp;
        uint16_t rflags = ntohs(rhdr->flags);
        rflags |= FLAG_QR;
        rflags = (rflags & ~0x000F) | RCODE_NOTIMP;
        rhdr->flags   = htons(rflags);
        rhdr->ancount = 0;
        rhdr->nscount = 0;
        rhdr->arcount = 0;
        return DNS_HEADER_LEN;
    }

    /* 質問セクション解析 */
    dns_question_t question;
    size_t consumed = 0;
    if (parse_question(req, req_len, DNS_HEADER_LEN,
                       &question, &consumed) < 0) {
        /* FORMERR */
        memcpy(resp, req, DNS_HEADER_LEN);
        dns_header_t *rhdr = (dns_header_t *)resp;
        uint16_t rflags = ntohs(rhdr->flags);
        rflags |= FLAG_QR;
        rflags = (rflags & ~0x000F) | RCODE_FORMERR;
        rhdr->flags   = htons(rflags);
        rhdr->ancount = 0;
        rhdr->nscount = 0;
        rhdr->arcount = 0;
        return DNS_HEADER_LEN;
    }

    return build_response(req, req_len, &question, resp, resp_size);
}

/* ───────── create_udp_socket ───────── */

static int create_udp_socket(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port        = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    return fd;
}

/* ───────── main ───────── */

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return 1;
    }

    uint16_t port = (uint16_t)atoi(argv[1]);
    if (port == 0) {
        fprintf(stderr, "Invalid port: %s\n", argv[1]);
        return 1;
    }

    int fd = create_udp_socket(port);
    if (fd < 0) return 1;

    printf("minidns listening on port %u\n", port);

    uint8_t req_buf[DNS_MAX_MSG];
    uint8_t resp_buf[DNS_MAX_MSG];

    for (;;) {
        struct sockaddr_in client;
        socklen_t client_len = sizeof(client);

        ssize_t req_len = recvfrom(fd, req_buf, sizeof(req_buf), 0,
                                   (struct sockaddr *)&client, &client_len);
        if (req_len < 0) {
            if (errno == EINTR) continue;
            perror("recvfrom");
            continue;
        }

        /* クエリログ (パースできれば) */
        dns_question_t q_log;
        size_t dummy;
        if ((size_t)req_len >= DNS_HEADER_LEN &&
            parse_question(req_buf, (size_t)req_len, DNS_HEADER_LEN,
                           &q_log, &dummy) == 0) {
            log_query(&client, &q_log);
        }

        int resp_len = handle_query(req_buf, (size_t)req_len,
                                    resp_buf, sizeof(resp_buf));
        if (resp_len <= 0) continue;

        sendto(fd, resp_buf, (size_t)resp_len, 0,
               (struct sockaddr *)&client, client_len);
    }

    close(fd);
    return 0;
}
