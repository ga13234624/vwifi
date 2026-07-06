#ifndef _VWIFI_H_
#define _VWIFI_H_

#ifdef __KERNEL__
    #include <linux/types.h>
    #include <linux/rhashtable.h>
    #include <linux/if_ether.h>
    #include <linux/slab.h>     
    #include <linux/rcupdate.h> 
    #include <linux/ktime.h>
    #include <linux/math64.h>

    #define VWIFI_RSSI_FLUCTUATION 5
    #define VWIFI_DEFAULT_RSSI -72
    #define VWIFI_IS_DENIED -1000
    #define VWIFI_DEFAULT_RATE_KBPS 54000  /* Default 54 Mbps */
    #define VWIFI_DEFAULT_DELAY_US 0       /* Default 0 delay */
    #define VWIFI_DEFAULT_JITTER_US 0      /* Default 0 jitter */
    #define SIN_S3_MIN (-(1 << 12))
    #define SIN_S3_MAX (1 << 12)

    struct vwifi_link_key {
        u8 src_mac[ETH_ALEN];
        u8 dst_mac[ETH_ALEN];
    } __packed;

    struct vwifi_link {
        struct vwifi_link_key key;
        struct rhash_head node;
        struct rcu_head rcu;

        bool is_denied;
        s8 base_rssi;
        u32 delay_us;
        u32 jitter_us;
        u32 max_rate_kbps;
    };
    
    static const struct rhashtable_params vwifi_rhash_params = {
        .head_offset = offsetof(struct vwifi_link, node),
        .key_offset = offsetof(struct vwifi_link, key),
        .key_len = sizeof(struct vwifi_link_key),
        .automatic_shrinking = true,
    };

    static inline struct vwifi_link *vwifi_link_lookup(struct rhashtable *tbl, const u8 *src_mac, const u8 *dst_mac)
    {
        struct vwifi_link_key key;
        ether_addr_copy(key.src_mac, src_mac);
        ether_addr_copy(key.dst_mac, dst_mac);

        return rhashtable_lookup_fast(tbl, &key, vwifi_rhash_params);
    }

    static inline void vwifi_link_update_params(struct vwifi_link *link, bool is_denied, s8 base_rssi, u32 delay_us, u32 jitter_us, u32 max_rate_kbps)
    {
        link->is_denied = is_denied;
        link->base_rssi = base_rssi;
        link->delay_us = delay_us;
        link->jitter_us = jitter_us;
        link->max_rate_kbps = max_rate_kbps;
    }

    static inline int vwifi_link_update(struct rhashtable *tbl, const u8 *src_mac, const u8 *dst_mac, bool is_denied, s8 base_rssi, u32 delay_us, u32 jitter_us, u32 max_rate_kbps)
    {
        struct vwifi_link_key key;
        struct vwifi_link *link;

        ether_addr_copy(key.src_mac, src_mac);
        ether_addr_copy(key.dst_mac, dst_mac);

        rcu_read_lock();
        link = rhashtable_lookup_fast(tbl, &key, vwifi_rhash_params);
        rcu_read_unlock();

        if (link) {
            vwifi_link_update_params(link, is_denied, base_rssi, delay_us, jitter_us, max_rate_kbps);
            return 0;
        } else {
            link = kzalloc(sizeof(*link), GFP_ATOMIC);
            if (!link) return -ENOMEM;

            link->key = key;
            vwifi_link_update_params(link, is_denied, base_rssi, delay_us, jitter_us, max_rate_kbps);

            if (rhashtable_insert_fast(tbl, &link->node, vwifi_rhash_params)) {
                kfree(link);
                return -EEXIST;
            }
        }
        return 0;
    }

    static inline int vwifi_link_delete(struct rhashtable *tbl, const u8 *src_mac, const u8 *dst_mac)
    {
        struct vwifi_link *link;
        struct vwifi_link_key key;

        ether_addr_copy(key.src_mac, src_mac);
        ether_addr_copy(key.dst_mac, dst_mac);

        rcu_read_lock();
        link = rhashtable_lookup_fast(tbl, &key, vwifi_rhash_params);
        rcu_read_unlock();

        if (!link) return -ENOENT;

        if (rhashtable_remove_fast(tbl, &link->node, vwifi_rhash_params)) {
            return -EBUSY;
        }

        kfree_rcu(link, rcu);
        return 0;
    }

    static void vwifi_link_free_cb(void *ptr, void *arg)
    {
        struct vwifi_link *link = ptr;
        kfree(link);
    }

    static inline s32 __sin_s3(s32 x)
    {
        const int32_t n = 6, A = 12, p = 10, r = 2 * n - p, s = n + p + 1 - A;
        x = x << (30 - n);
        if ((x ^ (x << 1)) < 0)
            x = (1 << 31) - x;
        x = x >> (30 - n);
        return (x * ((3 << p) - ((x * x) >> r))) >> s;
    }

    static inline s32 rand_int_smooth(s32 low, s32 up, s32 seed)
    {
        s32 result = __sin_s3(seed) - SIN_S3_MIN;
        result = (result * (up - low)) / (SIN_S3_MAX - SIN_S3_MIN);
        result += low;
        return result;
    }

    static inline s32 vwifi_get_current_rssi(struct rhashtable *tbl, const u8 *src_mac, const u8 *dst_mac)
    {
        struct vwifi_link *link_info;
        s32 base_rssi = VWIFI_DEFAULT_RSSI; 
        bool is_denied = false;

        rcu_read_lock();
        link_info = vwifi_link_lookup(tbl, src_mac, dst_mac);
        if (link_info) {
            base_rssi = link_info->base_rssi;
            is_denied = link_info->is_denied;
        }
        rcu_read_unlock();

        if (is_denied) return VWIFI_IS_DENIED;

        return rand_int_smooth(base_rssi - VWIFI_RSSI_FLUCTUATION, 
                               base_rssi + VWIFI_RSSI_FLUCTUATION, jiffies);
    }


    #define ETH_P_VWIFI_SYNC 0x88B5 

    enum vwifi_sync_cmd {
        VWIFI_SYNC_CMD_SET = 1,
        VWIFI_SYNC_CMD_DEL = 2,
    };

    struct vwifi_link_sync_payload {
        u8  cmd;               
        u8  src_mac[ETH_ALEN];
        u8  dst_mac[ETH_ALEN];
        u8  is_denied;
        s8  base_rssi;
        u32 delay_us;
        u32 jitter_us;
        u32 max_rate_kbps;
    } __packed;


    extern int vwifi_apply_physics(struct sk_buff *skb, const u8 *src_mac, const u8 *dst_mac,
                               u32 *out_delay_us, s8 *out_rssi);
    extern s32 vwifi_phy_get_rssi(const u8 *src_mac, const u8 *dst_mac);

#endif 


enum {
    VWIFI_CMD_SET_MEDIUM = 1,
    VWIFI_CMD_GET_MEDIUM,
    VWIFI_CMD_DEL_MEDIUM,
    __VWIFI_CMD_MAX,
};

enum {
    VWIFI_ATTR_UNSPEC,
    VWIFI_ATTR_MAC_SRC,
    VWIFI_ATTR_MAC_DST,
    //
    VWIFI_ATTR_IS_DENIED,
    VWIFI_ATTR_BASE_RSSI,
    VWIFI_ATTR_DELAY_US,  
    VWIFI_ATTR_JITTER_US,  
    VWIFI_ATTR_MAX_RATE,    
    //
    __VWIFI_ATTR_MAX,
};

#define VWIFI_ATTR_MAX (__VWIFI_ATTR_MAX - 1)

#endif 