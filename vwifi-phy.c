#include <net/genetlink.h>
#include <linux/errno.h>
#include <linux/rcupdate.h>
#include <linux/random.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/workqueue.h>
#include "vwifi.h"

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("National Cheng Kung University, Taiwan");
MODULE_DESCRIPTION("VWIFI Host Physics & Management Backend");

static const u32 vwifi_per_lut[71] = {
        0,     0,     0,     0,     0,     0,     0,     0,     0,     0, 
        0,     0,     0,     0,     0,     0,     0,     0,     0,     0, 
        0,     0,     0,     0,     0,     0,     0,     0,     0,     0, 
        0,     0,     0,     0,     0,     0,     0,     0,     0,     0, 
        0,     0,     0,     0,     0,     0,     0,     1,     5,    17, 
       58,   179,   511,  1351,  3201,  6291,  9162,  9976,  9999,  9999, 
    10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000, 
    10000, 
};

static struct rhashtable vwifi_link_table;

struct vwifi_delayed_skb {
    struct delayed_work dwork;
    struct sk_buff *skb;
    struct nf_hook_state state;
};

static inline u32 calculate_per_from_rssi(s32 current_rssi)
{
    if (current_rssi >= -30) {
        return 0;
    }
    
    if (current_rssi <= -100) {
        return 10000;
    }
    
    int index = -current_rssi - 30;
    return vwifi_per_lut[index];
}



static inline bool vwifi_should_drop(u32 drop_prob)
{
    if (drop_prob == 0) {
        return false;
    }
    
    if (drop_prob >= 10000) {
        return true;
    }

    return (get_random_u32() % 10000) < drop_prob;
}




static inline u32 vwifi_calculate_tx_delay_us(u32 base_delay_us, u32 jitter_us, u32 rate_kbps, unsigned int skb_len) 
{
    u32 current_jitter = 0;
    u64 serialization_delay_us = 0;

    if (rate_kbps == 0) {
        rate_kbps = 1; 
    }

    if (jitter_us > 0) {
        current_jitter = get_random_u32() % jitter_us;
    }

    serialization_delay_us = (skb_len * 8 * 1000) / rate_kbps;

    return base_delay_us + current_jitter + serialization_delay_us;
}



static struct genl_family vwifi_gnl_family;
static const struct nla_policy vwifi_medium_policy[VWIFI_ATTR_MAX + 1] = {
    [VWIFI_ATTR_MAC_SRC]    = { .type = NLA_BINARY, .len = ETH_ALEN },
    [VWIFI_ATTR_MAC_DST]    = { .type = NLA_BINARY, .len = ETH_ALEN },
    [VWIFI_ATTR_IS_DENIED]  = { .type = NLA_U8 },   
    [VWIFI_ATTR_BASE_RSSI]  = { .type = NLA_S8 },  
    [VWIFI_ATTR_DELAY_US]   = { .type = NLA_U32 }, 
    [VWIFI_ATTR_JITTER_US]  = { .type = NLA_U32 }, 
    [VWIFI_ATTR_MAX_RATE]   = { .type = NLA_U32 }, 
};

static void vwifi_host_broadcast_sync(struct vwifi_link_sync_payload *payload)
{
    struct net_device *br_dev = dev_get_by_name(&init_net, "br0"); 
    struct sk_buff *skb;
    struct ethhdr *eth;

    if (!br_dev) {
        return; 
    }

    skb = alloc_skb(sizeof(struct ethhdr) + sizeof(*payload) + LL_RESERVED_SPACE(br_dev), GFP_ATOMIC);
    if (!skb) goto out;

    skb_reserve(skb, LL_RESERVED_SPACE(br_dev));
    skb_reset_mac_header(skb);
    
    skb_put(skb, sizeof(struct ethhdr));
    eth = eth_hdr(skb);
    eth_broadcast_addr(eth->h_dest);         
    eth_zero_addr(eth->h_source);           
    eth->h_proto = htons(ETH_P_VWIFI_SYNC);  
    

    skb_put_data(skb, payload, sizeof(*payload));

    skb->dev = br_dev;
    skb->protocol = htons(ETH_P_VWIFI_SYNC);
    
    dev_queue_xmit(skb);

out:
    dev_put(br_dev);
}

static int vwifi_set_medium_handler(struct sk_buff *skb, struct genl_info *info)
{
    if (!info->attrs[VWIFI_ATTR_MAC_SRC] || 
        !info->attrs[VWIFI_ATTR_MAC_DST] ||
        !info->attrs[VWIFI_ATTR_IS_DENIED] || 
        !info->attrs[VWIFI_ATTR_BASE_RSSI] ||
        !info->attrs[VWIFI_ATTR_DELAY_US] || 
        !info->attrs[VWIFI_ATTR_JITTER_US] ||
        !info->attrs[VWIFI_ATTR_MAX_RATE]) {
        
        pr_err("vwifi: Missing attributes! User-space must provide ALL parameters.\n");
        return -EINVAL; 
    }

    u8 *src = nla_data(info->attrs[VWIFI_ATTR_MAC_SRC]);
    u8 *dst = nla_data(info->attrs[VWIFI_ATTR_MAC_DST]);
    bool is_denied = (bool)nla_get_u8(info->attrs[VWIFI_ATTR_IS_DENIED]);
    s8 base_rssi = nla_get_s8(info->attrs[VWIFI_ATTR_BASE_RSSI]);
    u32 delay = nla_get_u32(info->attrs[VWIFI_ATTR_DELAY_US]);
    u32 jitter = nla_get_u32(info->attrs[VWIFI_ATTR_JITTER_US]);
    u32 rate = nla_get_u32(info->attrs[VWIFI_ATTR_MAX_RATE]);

    int err = vwifi_link_update(&vwifi_link_table, src, dst, is_denied, base_rssi, delay, jitter, rate);

    if (err == 0) {
        struct vwifi_link_sync_payload payload = {0}; 
        payload.cmd = VWIFI_SYNC_CMD_SET;            
        memcpy(payload.src_mac, src, ETH_ALEN);
        memcpy(payload.dst_mac, dst, ETH_ALEN);
        payload.is_denied = is_denied;
        payload.base_rssi = base_rssi;
        payload.delay_us = delay;
        payload.jitter_us = jitter;
        payload.max_rate_kbps = rate;

        vwifi_host_broadcast_sync(&payload);
    }

    return err;
}


static int vwifi_fill_link_info(struct sk_buff *skb, struct vwifi_link *link)
{
    if (nla_put(skb, VWIFI_ATTR_MAC_SRC, ETH_ALEN, link->key.src_mac) ||
        nla_put(skb, VWIFI_ATTR_MAC_DST, ETH_ALEN, link->key.dst_mac) ||
        nla_put_u8(skb, VWIFI_ATTR_IS_DENIED, link->is_denied) ||
        nla_put_s8(skb, VWIFI_ATTR_BASE_RSSI, link->base_rssi) ||
        nla_put_u32(skb, VWIFI_ATTR_DELAY_US, link->delay_us) ||
        nla_put_u32(skb, VWIFI_ATTR_JITTER_US, link->jitter_us) ||
        nla_put_u32(skb, VWIFI_ATTR_MAX_RATE, link->max_rate_kbps))
        return -1;
    return 0;
}

static int vwifi_get_medium_doit(struct sk_buff *skb, struct genl_info *info)
{
    struct sk_buff *msg;
    struct vwifi_link *link;
    void *hdr;
    u8 *src, *dst;

    if (!info->attrs[VWIFI_ATTR_MAC_SRC] || !info->attrs[VWIFI_ATTR_MAC_DST])
        return -EINVAL;

    src = nla_data(info->attrs[VWIFI_ATTR_MAC_SRC]);
    dst = nla_data(info->attrs[VWIFI_ATTR_MAC_DST]);

    link = vwifi_link_lookup(&vwifi_link_table, src, dst);
    if (!link)
        return -ENOENT;

    msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
    if (!msg)
        return -ENOMEM;

    hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq, &vwifi_gnl_family, 0, VWIFI_CMD_GET_MEDIUM);
    if (!hdr) {
        nlmsg_free(msg);
        return -EMSGSIZE;
    }

    if (vwifi_fill_link_info(msg, link) < 0) {
        genlmsg_cancel(msg, hdr);
        nlmsg_free(msg);
        return -EMSGSIZE;
    }

    genlmsg_end(msg, hdr);
    return genlmsg_reply(msg, info);
}

static int vwifi_get_medium_dumpit(struct sk_buff *skb, struct netlink_callback *cb)
{
    struct rhashtable_iter iter;
    struct vwifi_link *link;
    void *hdr;

    if (cb->args[0] == 1)
        return 0;

    rhashtable_walk_enter(&vwifi_link_table, &iter);
    rhashtable_walk_start(&iter);

    while ((link = rhashtable_walk_next(&iter)) && !IS_ERR(link)) {
        hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid, cb->nlh->nlmsg_seq,
                          &vwifi_gnl_family, NLM_F_MULTI, VWIFI_CMD_GET_MEDIUM);
        if (!hdr)
            break;

        if (vwifi_fill_link_info(skb, link) < 0) {
            genlmsg_cancel(skb, hdr);
            break;
        }
        genlmsg_end(skb, hdr);
    }

    rhashtable_walk_stop(&iter);
    rhashtable_walk_exit(&iter);

    if (link == NULL)
        cb->args[0] = 1;

    return skb->len;
}

static int vwifi_del_medium_handler(struct sk_buff *skb, struct genl_info *info) {
    if (!info->attrs[VWIFI_ATTR_MAC_SRC] ||
        !info->attrs[VWIFI_ATTR_MAC_DST]) {
        pr_err("vwifi: del requires MAC_SRC and MAC_DST\n");
        return -EINVAL;
    }
    u8 *src = nla_data(info->attrs[VWIFI_ATTR_MAC_SRC]);
    u8 *dst = nla_data(info->attrs[VWIFI_ATTR_MAC_DST]);
    
    int err = vwifi_link_delete(&vwifi_link_table, src, dst);
    
    if (err == 0) {
        struct vwifi_link_sync_payload payload = {0}; 
        payload.cmd = VWIFI_SYNC_CMD_DEL;             
        memcpy(payload.src_mac, src, ETH_ALEN);
        memcpy(payload.dst_mac, dst, ETH_ALEN);

        vwifi_host_broadcast_sync(&payload);
    }

    return err;
}

static const struct genl_ops vwifi_gnl_ops[] = {
    {
        .cmd = VWIFI_CMD_SET_MEDIUM,
        .doit = vwifi_set_medium_handler,
        .policy = vwifi_medium_policy,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = VWIFI_CMD_GET_MEDIUM,
        .doit = vwifi_get_medium_doit,    
        .dumpit = vwifi_get_medium_dumpit, 
        .policy = vwifi_medium_policy,
    },
    {
        .cmd = VWIFI_CMD_DEL_MEDIUM,   
        .doit = vwifi_del_medium_handler,
        .policy = vwifi_medium_policy,
        .flags = GENL_ADMIN_PERM,
    },
};

static struct genl_family vwifi_gnl_family = {
    .name = "VWIFI",
    .version = 1,
    .maxattr = VWIFI_ATTR_MAX,
    .policy = vwifi_medium_policy,
    .ops = vwifi_gnl_ops,
    .n_ops = ARRAY_SIZE(vwifi_gnl_ops),
    .module = THIS_MODULE,
};


int vwifi_apply_physics(struct sk_buff *skb, const u8 *src_mac, const u8 *dst_mac,
                               u32 *out_delay_us, s8 *out_rssi)
{
    struct vwifi_link *link_info;
    s32 base_rssi = VWIFI_DEFAULT_RSSI;
    bool is_denied = false;
    u32 delay_us = VWIFI_DEFAULT_DELAY_US;
    u32 jitter_us = VWIFI_DEFAULT_JITTER_US;
    u32 rate_kbps = VWIFI_DEFAULT_RATE_KBPS;

    rcu_read_lock();
    link_info = vwifi_link_lookup(&vwifi_link_table, src_mac, dst_mac);
    if (link_info) {
        is_denied = link_info->is_denied;
        base_rssi = link_info->base_rssi;
        delay_us  = link_info->delay_us;
        jitter_us = link_info->jitter_us;
        rate_kbps = link_info->max_rate_kbps;
    }
    rcu_read_unlock();

    if (is_denied) {
        return -EPERM; 
    }

    s32 current_rssi = rand_int_smooth(base_rssi - VWIFI_RSSI_FLUCTUATION, base_rssi + VWIFI_RSSI_FLUCTUATION, jiffies);
    if (out_rssi) *out_rssi = (s8)current_rssi;

    u32 per = calculate_per_from_rssi(current_rssi);
    if (vwifi_should_drop(per)) {
        pr_info_ratelimited("vwifi-host: [DROP] Packet dropped! PER: %u\n", per);
        return -EFAULT; 
    }

    if (out_delay_us) {
        *out_delay_us = vwifi_calculate_tx_delay_us(delay_us, jitter_us, rate_kbps, skb->len);
    }

    return 0;
}

static void vwifi_delayed_xmit_work(struct work_struct *work)
{
    struct vwifi_delayed_skb *dskb = container_of(work, struct vwifi_delayed_skb, dwork.work);

    dskb->state.okfn(dskb->state.net, dskb->state.sk, dskb->skb);
    
    kfree(dskb); 
}

static int vwifi_host_enqueue_delayed_skb(struct sk_buff *skb, u32 delay_us, const struct nf_hook_state *state)
{
    struct vwifi_delayed_skb *dskb;

    dskb = kmalloc(sizeof(*dskb), GFP_ATOMIC);
    if (!dskb) return -ENOMEM;

    dskb->skb = skb;
    dskb->state = *state;
    
    INIT_DELAYED_WORK(&dskb->dwork, vwifi_delayed_xmit_work);

    schedule_delayed_work(&dskb->dwork, usecs_to_jiffies(delay_us));
    
    return 0;
}

static unsigned int vwifi_packet_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
    struct ethhdr *eth;
    u32 total_delay_us = 0;
    s8 current_rssi = 0;
    int err;

    if (!skb || !skb_mac_header_was_set(skb))
        return NF_ACCEPT;

    eth = eth_hdr(skb);
    err = vwifi_apply_physics(skb, eth->h_source, eth->h_dest, &total_delay_us, &current_rssi);

    if (err != 0) {
        return NF_DROP;
    }

    if (total_delay_us > 0) {
        if (vwifi_host_enqueue_delayed_skb(skb, total_delay_us, state) == 0) {
            return NF_STOLEN;
        } else {
            pr_err_ratelimited("vwifi-host: [DROP] OOM in delay queue\n");
            return NF_DROP;
        }
    }

    return NF_ACCEPT;
}

static struct nf_hook_ops vwifi_nf_ops = {
    .hook     = vwifi_packet_hook,
    .pf       = NFPROTO_BRIDGE,
    .hooknum  = NF_BR_POST_ROUTING, 
    .priority = NF_BR_PRI_FIRST, 
};



static int __init vwifi_host_init(void)
{
    int err;
    pr_info("vwifi-host: Loading module...\n");

    err = rhashtable_init(&vwifi_link_table, &vwifi_rhash_params);
    if (err) {
        pr_err("vwifi-host: Failed to initialize link table\n");
        return err;
    }

    err = genl_register_family(&vwifi_gnl_family);
    if (err) {
        pr_err("vwifi-host: Failed to register Generic Netlink family\n");
        goto err_rhash;
    }

    err = nf_register_net_hook(&init_net, &vwifi_nf_ops);
    if (err) {
        pr_err("vwifi-host: Failed to register netfilter hook\n");
        goto err_genl;
    }

    pr_info("vwifi-host: Loaded successfully\n");
    return 0;

err_genl:
    genl_unregister_family(&vwifi_gnl_family);
err_rhash:
    rhashtable_destroy(&vwifi_link_table);
    return err;
}

static void __exit vwifi_host_exit(void)
{
    nf_unregister_net_hook(&init_net, &vwifi_nf_ops);
    
    genl_unregister_family(&vwifi_gnl_family);
    
    rhashtable_free_and_destroy(&vwifi_link_table, vwifi_link_free_cb, NULL);

    pr_info("vwifi-host: Module unloaded\n");
}

module_init(vwifi_host_init);
module_exit(vwifi_host_exit);

s32 vwifi_phy_get_rssi(const u8 *src_mac, const u8 *dst_mac)
{
    return vwifi_get_current_rssi(&vwifi_link_table,src_mac, dst_mac);
}
EXPORT_SYMBOL(vwifi_phy_get_rssi);

EXPORT_SYMBOL(vwifi_apply_physics);
