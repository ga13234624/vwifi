#include <getopt.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdint.h>
#include <netinet/ether.h>
#include <netlink/netlink.h>    
#include <netlink/genl/genl.h> 
#include <netlink/genl/ctrl.h> 
#include <netlink/attr.h> 
#include <sys/socket.h> 
#include <netinet/ether.h>
#include <netlink/msg.h> 
#include <netlink/attr.h> 
#include "netlink/socket.h"
#include "vwifi.h"


#define MAX_PAYLOAD 1024
#define LINE_LENGTH 20
#define MAX_DENYLIST_PAIR 5
#define VWIFI_STATUS_FILE "/sys/module/vwifi/initstate"


/* The function aims to check the status of vwifi kernel module */
bool vwifi_status_check()
{
    FILE *fp = fopen(VWIFI_STATUS_FILE, "r");
    if (!fp) {
        printf("vwifi status : not loaded\n");
        return false;
    }

    char read_buf[LINE_LENGTH];
    fgets(read_buf, LINE_LENGTH, fp);
    read_buf[strcspn(read_buf, "\n")] =
        0; /* Remove newline character from string */
    if (!strcmp("live", read_buf))
        printf("vwifi status : live\n");
    else {
        printf("vwifi status : %s\n", read_buf);
        return false;
    }
    return true;
}

/* Check if command line options are specified */
bool opt_set(int d, int s, int c)
{
    return d || s || c;
}

/* Check whether the number of source interfaces matches with the number of
 * destination interfaces */
bool denylist_pair_check(int src_len, int dest_len)
{
    return src_len == dest_len;
}

/* Copy destination and source interface pair into denylist buffer */
bool denylist_make(char *denylist, char *dest[], char *src[], int denylist_len)
{
    for (int i = 0; i < denylist_len; i++) {
        char tmp[LINE_LENGTH] = {'\0'};
        snprintf(tmp, LINE_LENGTH, "%s %s %s\n", dest[i], "denys", src[i]);
        if (strlen(tmp) + strlen(denylist) < NLMSG_SPACE(MAX_PAYLOAD))
            strcat(denylist, tmp);
        else {
            printf("Error: Denylist size exceeds the maximum size of buffer\n");
            return false;
        }
    }
    return true;
}

/* Send denylist to kernel using netlink socket */
bool denylist_send(char *denylist)
{
    int sock_fd = socket(PF_NETLINK, SOCK_RAW, NETLINK_USERSOCK);
    if (sock_fd < 0) {
        printf("Error: Can't open socket\n");
        return false;
    }

    struct sockaddr_nl src_addr = {
        .nl_family = AF_NETLINK,
        .nl_pid = getpid(),
    };

    bind(sock_fd, (struct sockaddr *) &src_addr, sizeof(src_addr));

    struct sockaddr_nl dest_addr = {
        .nl_family = AF_NETLINK,
        .nl_pid = 0,
        .nl_groups = 0,
    };

    struct nlmsghdr *nlh =
        (struct nlmsghdr *) calloc(1, NLMSG_SPACE(MAX_PAYLOAD));
    nlh->nlmsg_len = NLMSG_SPACE(MAX_PAYLOAD);
    nlh->nlmsg_pid = getpid();
    nlh->nlmsg_flags = 0;

    strncpy(NLMSG_DATA(nlh), denylist, MAX_PAYLOAD);

    struct iovec iov = {
        .iov_base = (void *) nlh,
        .iov_len = nlh->nlmsg_len,
    };

    struct msghdr msg = {
        .msg_name = (void *) &dest_addr,
        .msg_namelen = sizeof(dest_addr),
        .msg_iov = &iov,
        .msg_iovlen = 1,
    };

    printf("Configuring denylist for vwifi...\n");
    sendmsg(sock_fd, &msg, 0);

    recvmsg(sock_fd, &msg, 0);
    printf("Message from vwifi: %s\n", (char *) NLMSG_DATA(nlh));

    close(sock_fd);

    return true;
}

static int vwifi_dump_callback(struct nl_msg *msg, void *arg){
    
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));

    struct nlattr *attrs[VWIFI_ATTR_MAX + 1];

    nla_parse(attrs, VWIFI_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL);

     if (attrs[VWIFI_ATTR_MAC_SRC] && attrs[VWIFI_ATTR_MAC_DST]) {
        
        uint8_t *src = nla_data(attrs[VWIFI_ATTR_MAC_SRC]);
        uint8_t *dst = nla_data(attrs[VWIFI_ATTR_MAC_DST]);
        uint8_t is_denied = attrs[VWIFI_ATTR_IS_DENIED] ? nla_get_u8(attrs[VWIFI_ATTR_IS_DENIED]) : 0;
        int8_t base_rssi = attrs[VWIFI_ATTR_BASE_RSSI] ? (int8_t)nla_get_u8(attrs[VWIFI_ATTR_BASE_RSSI]) : 0;
        uint32_t delay_us = attrs[VWIFI_ATTR_DELAY_US] ? nla_get_u32(attrs[VWIFI_ATTR_DELAY_US]) : 0;
        uint32_t jitter_us = attrs[VWIFI_ATTR_JITTER_US] ? nla_get_u32(attrs[VWIFI_ATTR_JITTER_US]) : 0;
        uint32_t max_rate = attrs[VWIFI_ATTR_MAX_RATE] ? nla_get_u32(attrs[VWIFI_ATTR_MAX_RATE]) : 0;


        printf("Link: %02x:%02x:%02x:%02x:%02x:%02x <-> %02x:%02x:%02x:%02x:%02x:%02x | Deny: %d | RSSI: %d dBm | Delay: %u us | Jitter: %u us | Rate: %u kbps\n",
                src[0], src[1], src[2], src[3], src[4], src[5],
                dst[0], dst[1], dst[2], dst[3], dst[4], dst[5],
                is_denied, base_rssi, delay_us, jitter_us, max_rate);

        }
    
    return NL_SKIP;

}

static int send_medium_netlink_msg(int nl_cmd, bool is_dump, uint8_t *src_mac, uint8_t *dst_mac, 
                                   bool has_src, bool has_dst,
                                   uint8_t is_denied, int8_t base_rssi, 
                                   uint32_t delay_us, uint32_t jitter_us, uint32_t max_rate){

    struct nl_sock *socket; 
    struct nl_msg *msg;    
    int family_id;          
    int ret = 0;           

    socket = nl_socket_alloc();
    if(!socket) return -1;

    if(genl_connect(socket) < 0) goto out_free_socket;

    family_id = genl_ctrl_resolve(socket, "VWIFI");
    if(family_id < 0) goto out_free_socket;

    msg = nlmsg_alloc();
    if(!msg) goto out_free_socket;

    int nl_flags = is_dump ? NLM_F_DUMP : 0;
    genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family_id, 0, nl_flags, nl_cmd, 1);

    if (has_src) nla_put(msg, VWIFI_ATTR_MAC_SRC, 6, src_mac);
    
    if (has_dst) nla_put(msg, VWIFI_ATTR_MAC_DST, 6, dst_mac);

    if (nl_cmd == VWIFI_CMD_SET_MEDIUM) {
        nla_put_u8(msg, VWIFI_ATTR_IS_DENIED, is_denied); 
        nla_put_u8(msg, VWIFI_ATTR_BASE_RSSI, (uint8_t)base_rssi);  
        nla_put_u32(msg, VWIFI_ATTR_DELAY_US, delay_us);
        nla_put_u32(msg, VWIFI_ATTR_JITTER_US, jitter_us);
        nla_put_u32(msg, VWIFI_ATTR_MAX_RATE, max_rate);
    }
    if (is_dump || nl_cmd == VWIFI_CMD_GET_MEDIUM) {
    // if (nl_cmd == VWIFI_CMD_GET_MEDIUM) { 檢查是否可行 不用IS_DUMP
        nl_socket_modify_cb(socket, NL_CB_VALID, NL_CB_CUSTOM, vwifi_dump_callback, NULL);
        nl_send_auto(socket, msg);
        nl_recvmsgs_default(socket); 
        nlmsg_free(msg);
    } else {
        ret = nl_send_sync(socket, msg);
        if (ret < 0) {
            fprintf(stderr, "Kernel Error: %s\n", nl_geterror(ret));
        }
    }

    
    nl_socket_free(socket);
    return ret;

out_free_socket:
    if (socket) nl_socket_free(socket);
    return ret;

}


static void mac_str_to_bin(char *str, uint8_t *mac) {
    struct ether_addr *addr = ether_aton(str); 
    if (addr) {
        memcpy(mac, addr->ether_addr_octet, 6); 
    }
}


int do_medium_cmd(int argc, char *argv[]){
    if(argc < 1) goto usage;

    char *action = argv[0];
    int nl_cmd = -1;
    bool is_dump = false;

    if(strcmp(action, "ls") == 0){
            nl_cmd = VWIFI_CMD_GET_MEDIUM;
            is_dump = true;
    }else if(strcmp(action, "set") == 0){
            nl_cmd = VWIFI_CMD_SET_MEDIUM;
    }else if(strcmp(action, "del") == 0){
            nl_cmd = VWIFI_CMD_DEL_MEDIUM;
    }else if(strcmp(action, "get") == 0){
            nl_cmd = VWIFI_CMD_GET_MEDIUM;
    }else{
            goto usage;
    }

    uint8_t src_mac[6] = {0}, dst_mac[6] = {0};
    bool has_src = false, has_dst = false;

    uint8_t is_denied = 0;
    int8_t base_rssi = 0;
    uint32_t delay_us = 0;
    uint32_t jitter_us = 0;
    uint32_t max_rate = 0;

    bool has_denied = false, has_rssi = false, has_delay = false;
    bool has_jitter = false, has_rate = false;


    int c;
    optind = 1;
    while ((c = getopt(argc, argv, "s:d:b:r:l:j:m:")) != -1) {
        switch (c) {
        case 's':
            mac_str_to_bin(optarg, src_mac);
            has_src = true;
            break;
        case 'd':
            mac_str_to_bin(optarg, dst_mac);
            has_dst = true;
            break;
        case 'b':
            is_denied = (uint8_t)atoi(optarg);
            has_denied = true;
            break;
        case 'r':
            base_rssi = (int8_t)atoi(optarg);
            has_rssi = true;
            break;
        case 'l':
            delay_us = (uint32_t)atoi(optarg);
            has_delay = true;
            break;
        case 'j':
            jitter_us = (uint32_t)atoi(optarg);
            has_jitter = true;
            break;
        case 'm':
            max_rate = (uint32_t)atoi(optarg);
            has_rate = true;
            break;
        default:
           goto usage;
        }
    }

    if (nl_cmd == VWIFI_CMD_SET_MEDIUM) {
        if (!has_src || !has_dst || !has_denied || !has_rssi || !has_delay || !has_jitter || !has_rate) {
            fprintf(stderr, "Error: The 'set' operation requires all physical link parameters to be specified.\n");
            goto usage;
        }

        if (is_denied != 0 && is_denied != 1) {
            fprintf(stderr, "Error: Invalid link state flag '%d'. Allowed values are 0 (Permit) or 1 (Drop).\n", is_denied);
            return -1;
        }

        if (base_rssi < -100 || base_rssi > -30) {
            fprintf(stderr, "Error: Invalid base RSSI value (%d dBm). The acceptable physical range is between -100 and -30 dBm.\n", base_rssi);
            return -1;
        }

        if (delay_us > 1000000) {
            fprintf(stderr, "Error: Delay value exceeds the maximum threshold of 1,000,000 us (1 second).\n");
            return -1;
        }

        if (jitter_us > 500000) {
            fprintf(stderr, "Error: Jitter value exceeds the maximum threshold of 500,000 us (0.5 seconds).\n");
            return -1;
        }

        if (max_rate < 1000 || max_rate > 10000000) {
            fprintf(stderr, "Error: Maximum transmission rate must be strictly within the range of 1,000 to 10,000,000 kbps.\n");
            return -1;
        }

    } else if (nl_cmd == VWIFI_CMD_GET_MEDIUM || nl_cmd == VWIFI_CMD_DEL_MEDIUM) {
        if (!is_dump && (!has_src || !has_dst)) {
            fprintf(stderr, "Error: Action '%s' requires both source (-s) and destination (-d) MAC addresses.\n", action);
            return -1;
        }
    }

    if (send_medium_netlink_msg(nl_cmd, is_dump, src_mac, dst_mac, has_src, has_dst, 
                                is_denied, base_rssi, delay_us, jitter_us, max_rate) < 0) {
        fprintf(stderr, "Error: Failed to communicate with the vwifi kernel module via Netlink.\n");
        return -1;
    }

    if (!is_dump) {
        printf("Success: command [%s] executed.\n", action);
    }else {
       printf("Dump request sent successfully.\n");
    }



    return 0;

usage:
    printf("Usage: vwifi-tool medium <ls|set|del|get> [options]\n\n");
    printf("Options:\n");
    printf("  -s <MAC>  Source MAC address (e.g., 00:11:22:33:44:55)\n");
    printf("  -d <MAC>  Destination MAC address\n");
    printf("  -b <0|1>  Link state flag (0: Permit, 1: Drop)\n");
    printf("  -r <num>  Base RSSI in dBm (-100 to -30)\n");
    printf("  -l <num>  Propagation delay in microseconds (us) [1000 us = 1 ms]\n");
    printf("  -j <num>  Delay jitter in microseconds (us)      [1000 us = 1 ms]\n");
    printf("  -m <num>  Maximum transmission rate in kbps      [54000 = 54 Mbps]\n");
    printf("\nExample:\n");
    printf("  vwifi-tool medium set -s 02:00:00:00:00:01 -d 02:00:00:00:00:02 -b 0 -r -65 -l 1000 -j 100 -m 54000\n");
    return -1;
}

void print_detailed_help()
{
    printf("vwifi-tool: Virtual WiFi Management Tool\n");
    printf("=========================================\n\n");
    
    printf("1. Legacy Blacklist Control (Raw Netlink)\n");
    printf("   Usage: vwifi-tool [-d <dest>] [-s <src>] [-c]\n");
    printf("     -d <ifname>  Add destination interface to denylist\n");
    printf("     -s <ifname>  Add source interface to denylist\n");
    printf("     -c           Clear all entries in the denylist\n\n");

    printf("2. Physics Environment Control (Generic Netlink)\n");
    printf("   Usage: vwifi-tool medium <command> [options]\n");
    printf("   Commands:\n");
    printf("     set          Add or update a simulated link (Requires ALL parameters)\n");
    printf("     get          Query details of a specific link\n");
    printf("     del          Delete a simulated link\n");
    printf("     ls           Dump all simulated link settings\n\n");
    
    printf("   Options for 'medium set':\n");
    printf("     -s <MAC>     Source MAC address\n");
    printf("     -d <MAC>     Destination MAC address\n");
    printf("     -b <0|1>     Link state flag (0: Permit, 1: Drop)\n");
    printf("     -r <num>     Base RSSI in dBm (-100 to -30)\n");
    printf("     -l <num>     Propagation delay in microseconds (us)\n");
    printf("     -j <num>     Delay jitter in microseconds (us)\n");
    printf("     -m <num>     Maximum transmission rate in kbps\n\n");

    printf("Example:\n");
    printf("  vwifi-tool medium set -s 02:00:00:00:00:01 -d 02:00:00:00:00:02 -b 0 -r -65 -l 1000 -j 10 -m 54000\n");
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        printf("vwifi-tool: virtual wifi management tool\n");
        printf("Usage: \n");
        printf("  vwifi-tool medium [options]   - Physics environment control (New)\n");
        printf("  vwifi-tool [-d/-s/-c]         - Interface denylist control (Old)\n");
        return 0;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_detailed_help();
        return 0;
    }

    // if (!vwifi_status_check()){
    //     fprintf(stderr, "Error: vwifi module not found. Did you forget to insmod?\n");
    //     exit(1);
    // }
        
    return do_medium_cmd(argc - 2, argv + 2);
}