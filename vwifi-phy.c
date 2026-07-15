#include <net/genetlink.h>
#include <linux/errno.h>
#include <linux/rcupdate.h>
#include <linux/etherdevice.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include "vwifi.h"

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("National Cheng Kung University, Taiwan");
MODULE_DESCRIPTION("VWIFI Host Physics & Management Backend");


static struct rhashtable vwifi_link_table;

static struct vwifi_link_sink __rcu *vwifi_sink;


void vwifi_phy_register_sink(struct vwifi_link_sink *s)
{
    struct rhashtable_iter iter;
    struct vwifi_link *link;

    rcu_assign_pointer(vwifi_sink, s);

    /* Replay existing links so the new sink starts in sync */
    rhashtable_walk_enter(&vwifi_link_table, &iter);
    rhashtable_walk_start(&iter);
    while ((link = rhashtable_walk_next(&iter)) && !IS_ERR(link)) {
        struct vwifi_link_sync_payload p = {
            .cmd = VWIFI_SYNC_CMD_SET,
            .is_denied = link->is_denied,
            .base_rssi = link->base_rssi,
            .delay_us = link->delay_us,
            .jitter_us = link->jitter_us,
            .max_rate_kbps = link->max_rate_kbps,
        };
        ether_addr_copy(p.src_mac, link->key.src_mac);
        ether_addr_copy(p.dst_mac, link->key.dst_mac);
        s->update(&p);
    }
    rhashtable_walk_stop(&iter);
    rhashtable_walk_exit(&iter);

    pr_info("vwifi-phy: local sink attached\n");
}

EXPORT_SYMBOL_GPL(vwifi_phy_register_sink);

void vwifi_phy_unregister_sink(void)
{
    rcu_assign_pointer(vwifi_sink, NULL);
    synchronize_rcu();
    pr_info("vwifi-phy: local sink detached\n");
}
EXPORT_SYMBOL_GPL(vwifi_phy_unregister_sink);

static void vwifi_phy_notify_sink(struct vwifi_link_sync_payload *payload)
{
    struct vwifi_link_sink *s;

    rcu_read_lock();
    s = rcu_dereference(vwifi_sink);
    if (s)
        s->update(payload);
    rcu_read_unlock();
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

        vwifi_phy_notify_sink(&payload);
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
    struct sk_buff *msg = NULL;
    struct vwifi_link *link;
    void *hdr = NULL;
    u8 *src, *dst;
    int ret;

    if (!info->attrs[VWIFI_ATTR_MAC_SRC] || !info->attrs[VWIFI_ATTR_MAC_DST])
        return -EINVAL;

    src = nla_data(info->attrs[VWIFI_ATTR_MAC_SRC]);
    dst = nla_data(info->attrs[VWIFI_ATTR_MAC_DST]);

    rcu_read_lock();

    link = vwifi_link_lookup(&vwifi_link_table, src, dst);
    if (!link) {
        ret = -ENOENT;
        goto out_unlock;
    }

    msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
    if (!msg) {
        ret = -ENOMEM;
        goto out_unlock;
    }

    hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq, &vwifi_gnl_family,
                      0, VWIFI_CMD_GET_MEDIUM);
    if (!hdr) {
        ret = -EMSGSIZE;
        goto out_free_msg;
    }

    if (vwifi_fill_link_info(msg, link) < 0) {
        ret = -EMSGSIZE;
        goto out_cancel;
    }

    rcu_read_unlock();

    genlmsg_end(msg, hdr);
    return genlmsg_reply(msg, info);

out_cancel:
    genlmsg_cancel(msg, hdr);
out_free_msg:
    nlmsg_free(msg);
out_unlock:
    rcu_read_unlock();
    return ret;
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

        vwifi_phy_notify_sink(&payload);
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


    pr_info("vwifi-host: Loaded successfully\n");
    return 0;

err_rhash:
    rhashtable_destroy(&vwifi_link_table);
    return err;
}

static void __exit vwifi_host_exit(void)
{
    
    genl_unregister_family(&vwifi_gnl_family);
    
    rhashtable_free_and_destroy(&vwifi_link_table, vwifi_link_free_cb, NULL);

    pr_info("vwifi-host: Module unloaded\n");
}

module_init(vwifi_host_init);
module_exit(vwifi_host_exit);

