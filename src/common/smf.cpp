#include "smf.h"
//#include "smartController.h"
//#include "smartForwarder.h"

#include "protoDebug.h"
#include "protoString.h"
#include "smfHashMD5.h"
#include "smfHashSHA1.h"

#include "protoPktETH.h"
#include "protoPktIP.h"
#include "protoNet.h"
#include <random>
#ifndef WIN32
#include <ifaddrs.h>
#include <netinet/in.h>
#endif // !WIN32


const unsigned int Smf::DEFAULT_AGE_MAX = 10;  // 10 seconds
const unsigned int Smf::PRUNE_INTERVAL = 5;    // 5 seconds

#ifdef ELASTIC_MCAST
const unsigned int REPAIR_AGE_MAX = 30*1000000;  // 30 seconds in microseconds
const unsigned int REPAIR_IDLE_MAX = 30;         // 30 idle packets max?
const int REPAIR_DELTA_MAX = 8;
const unsigned int Smf::DEFAULT_REPAIR_CACHE_SIZE = 32;
const double Smf::DEFAULT_REPAIR_WINDOW = 0.500;  // 500 msec
#endif // ELASTIC_MCAST

// These are used to mark the IPSec "type" for DPD
const char Smf::AH = 0;
const char Smf::ESP = 1;

Smf::RelayType Smf::GetRelayType(const char* name)
{
    // TBD - support MPR_CDS and NS_MPR ???
    if (0 == strcmp(name, "cf"))
        return Smf::CF;
    else if (0 == strcmp(name, "smpr"))
        return Smf::S_MPR;
    else if (0 == strcmp(name, "ecds"))
        return Smf::E_CDS;
    else
        return Smf::INVALID;
}  // end Smf::GetRelayType()

Smf::Mode Smf::GetForwardingMode(const char* name)
{
    if (0 == strcmp(name, "push"))
        return PUSH;
    else if (0 == strcmp(name, "rpush"))
        return PUSH;
    else if (0 == strcmp(name, "merge"))
        return MERGE;
    else if (0 == strcmp(name, "rmerge"))
        return MERGE;
    else
        return RELAY;
}  // end Smf::GetForwardingMode()


Smf::Interface::Extension::Extension()
{
}

Smf::Interface::Extension::~Extension()
{
}

Smf::Interface::Interface(unsigned int ifIndex, const char *ifName)
 : if_index(ifIndex), if_name(ifName), resequence(false), is_tunnel(false),
   is_layered(false), is_igmp_proxy(false), link_local_replicate(false),
   is_reliable(false), use_etx(false),

   ump_sequence(0), ip_encapsulate(false), dup_detector(NULL),
   unicast_group_count(0),
#ifdef ELASTIC_MCAST
   repair_window(DEFAULT_REPAIR_WINDOW),
   elastic_mcast(false),
   managed(false),
   managed_memberships(),
#endif // ELASTIC_MCAST
   sent_count(0), retr_count(0), recv_count(0),
   mrcv_count(0), dups_count(0), asym_count(0), fwd_count(0), extension(NULL)
{
    tunnel_learn_dynamic = false;
    kernel_gre = false;
    gre_multipoint = false;
    gre_group_remote = false;
    gre_external = false;
    gre_rx_known = false;
    gre_rx_has_key = false;
    gre_rx_local = 0;
    gre_rx_remote = 0;
    gre_rx_key = 0;
}

Smf::Interface::~Interface()
{
    Destroy();
}

bool Smf::Interface::Init(bool useWindow)
{
    Destroy();
    if (useWindow)
    {
        SmfDpdWindow* dpdWindow = new SmfDpdWindow;
        if (NULL != dpdWindow)
        {
            if (!dpdWindow->Init(1024, 1024))
            {
                PLOG(PL_ERROR, "Smf::Interface::Init() error: dpdWindow init failed: %s\n", GetErrorString());
                return false;
            }
            dup_detector = static_cast<SmfDpd*>(dpdWindow);
        }
    }
    else
    {
        dup_detector = static_cast<SmfDpd*>(new SmfDpdTable(1024));
    }
    if (NULL == dup_detector)
    {
        PLOG(PL_ERROR, "Smf::Interface::Init() error: couldn't allocate dup_detector: %s\n", GetErrorString());
        return false;
    }
    return true;
}  // end Smf::Interface::Init()

void Smf::Interface::Destroy()
{
    if (NULL != extension)
    {
        delete extension;  // it's destructor will be called
        extension = NULL;
    }
    if (NULL != dup_detector)
    {
        dup_detector->Destroy();
        delete dup_detector;
        dup_detector = NULL;
    }
    // Remove us from assoc_target_list of anyone targeting us
    assoc_source_list.Destroy();  // this deletes the items which also removes them from the sources' target lists
    // Destroy our target list
    assoc_target_list.Destroy();
    ClearLearnedOverlays();
    tunnel_neighbors.Destroy();

}  // end Smf::Interface::Destroy()

void Smf::Interface::ClearLearnedOverlays()
{
    ProtoAddress overlay;
    ProtoAddressList::Iterator it(learned_overlays);
    while (it.GetNextAddress(overlay))
    {
        const ProtoAddress* underlay =
            static_cast<const ProtoAddress*>(learned_overlays.GetUserData(overlay));
        delete const_cast<ProtoAddress*>(underlay);
    }
    learned_overlays.Destroy();
}  // end Smf::Interface::ClearLearnedOverlays()

void Smf::Interface::NoteTunnelNeighbor(const ProtoAddress& underlay)
{
    if (!underlay.IsValid() || !underlay.IsUnicast() ||
        (ProtoAddress::ETH == underlay.GetType()))
        return;
    if (!tunnel_neighbors.Contains(underlay))
    {
        if (!tunnel_neighbors.Insert(underlay))
            PLOG(PL_ERROR, "Smf::Interface::NoteTunnelNeighbor() error: insert %s failed\n",
                 underlay.GetHostString());
        else
            PLOG(PL_DEBUG, "Smf::Interface::NoteTunnelNeighbor() %s: GRE neighbor %s\n",
                 GetNameStr(), underlay.GetHostString());
    }
}  // end Smf::Interface::NoteTunnelNeighbor()

bool Smf::Interface::IsTunnelNeighbor(const ProtoAddress& underlay) const
{
    return underlay.IsValid() && tunnel_neighbors.Contains(underlay);
}  // end Smf::Interface::IsTunnelNeighbor()

bool Smf::Interface::AddAssociate(InterfaceGroup& ifaceGroup, Interface& iface)
{
    // (TBD) Should we verify that there isn't already an "Associate"
    //       with for the given "iface"
    Associate* assoc = new Associate(ifaceGroup, iface);
    if (NULL == assoc)
    {
        PLOG(PL_ERROR, "Smf::Interface::AddAssociate() new Associate error: %s\n", GetErrorString());
        return false;
    }
    if (!iface.assoc_source_list.Append(*assoc))
    {
        PLOG(PL_ERROR, "Smf::Interface::AddAssociate() error: unable to add to target's associate source list\n");
        delete assoc;
        return false;
    }
    if (!assoc_target_list.Append(*assoc))
    {
        PLOG(PL_ERROR, "Smf::Interface::AddAssociate() error: unable to add to associate target list\n");
        delete assoc;  // note deletion also removes it from target's associate source list
        return false;
    }
    return true;
}  // end Smf::Interface::AddAssociate()

void Smf::Interface::RemoveAssociatesForGroup(InterfaceGroup& ifaceGroup)
{
    Associate* doomed[64];
    unsigned int count = 0;
    AssociateList::Iterator iterator(assoc_target_list);
    Associate* assoc;
    while (NULL != (assoc = iterator.GetNextItem()))
    {
        if (&assoc->GetInterfaceGroup() != &ifaceGroup)
            continue;
        if (count < 64)
            doomed[count++] = assoc;
    }
    for (unsigned int i = 0; i < count; i++)
    {
        doomed[i]->GetInterface().assoc_source_list.Remove(*doomed[i]);
        assoc_target_list.Remove(*doomed[i]);
        delete doomed[i];
    }
}  // end Smf::Interface::RemoveAssociatesForGroup()

bool Smf::Interface::EnqueueFrame(const char* frameBuf, unsigned int frameLen, SmfPacket::Pool* pktPool)
{
    if (frameLen > SmfPacket::PKT_SIZE_MAX)
    {
        PLOG(PL_ERROR, "Smf::Interface::EnqueueFrame() error: frame is too large\n");
        return false;
    }

    // First, make sure we have an "SmfPacket" to copy the frame into
    SmfPacket* smfPkt = (NULL != pktPool) ? pktPool->Get() : NULL;
    if (NULL == smfPkt) smfPkt = new SmfPacket();
    if (NULL == smfPkt)
    {
        PLOG(PL_ERROR, "Smf::Interface::EnqueueFrame() new SmfPkt error: %s\n", GetErrorString());
        return false;
    }
    // We offset by 2 bytes here so ProtoPktIP ends up with proper alignment
    UINT32* alignedBuffer = smfPkt->AccessBuffer();
    UINT16* ethBuffer = ((UINT16*)alignedBuffer) + 1;

    // Copy the frame to SmfPacket buffer (TBD - refactor nrlsmf code to avoid copy)
    memcpy(ethBuffer, frameBuf, frameLen);

    // Parse to pull out src:dst:proto information as flow identification
    // (TBD - pass pre-parsed details from receive SMF packet handling
    //        so we don't have to re-parse as we are doing here).
    ProtoPktETH ethPkt((UINT32*)ethBuffer, frameLen);
    if (!ethPkt.InitFromBuffer(frameLen))
    {
        // Note this should not happen since this frame was already parse earlier
        PLOG(PL_ERROR, "Smf::Interface::EnqueueFrame() error: bad Ether frame\n");
        return false;
    }
    // Only process IP packets (skip others)
    ProtoPktETH::Type ethType = (ProtoPktETH::Type)ethPkt.GetType();
    if ((ethType != ProtoPktETH::IP) && (ethType != ProtoPktETH::IPv6))
    {
        // Note this should not happen since this frame was already parse earlier
        PLOG(PL_ERROR, "Smf::Interface::EnqueueFrame() error: non-IP Ether type\n");
        return false;
    }
    // Map ProtoPktIP instance into buffer and init for processing.
    UINT32* ipBuffer = alignedBuffer + 4;
    unsigned int ipLen = frameLen - 14;
    ProtoPktIP ipPkt(ipBuffer, ipLen);
    if (!ipPkt.InitFromBuffer(ipLen))
    {
        PLOG(PL_ERROR, "SmfApp::OnPktCapture() error: bad IP packet\n");
        return false;
    }
    // Does a queue exist for this src:dst:proto flow?

    /*
    ProtoAddress srcAddr, dstAddr;
    ProtoPktIP::Protocol protocol;
    switch (ipPkt.GetVersion())
    {
        case 4:
        case 6:
        default:
        {

        }
    }
    */

    //SmfQueue* smfQueue = queue_list.FindQueue(srcAddr, dstAddr, protocol, 0);

    // TBD!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!

    return true;
}  // end Smf::Interface::EnqueueFrame()

bool Smf::Interface::SetUMPOption(ProtoPktIPv4& ipPkt, bool increment)
{
    // Does it already have any options?
    unsigned int offset = 0;  // will accrue total length of existing options
    if (ipPkt.HasOptions())
    {
        ProtoPktIPv4::Option::Iterator iterator(ipPkt);
        ProtoPktIPv4::Option option;
        while (iterator.GetNextOption(option))
        {
            if (ProtoPktIPv4::Option::UMP == option.GetType())
            {
                ProtoPktUMP& ump = static_cast<ProtoPktUMP&>(option);
                ump.SetSequence(ump_sequence);
                if (increment) ump_sequence += 1;
                ASSERT(ProtoAddress::IPv4 == ip_addr.GetType());
                ump.SetSrcAddr(ip_addr);
                ipPkt.CalculateChecksum();  // TBD - the delta could be done, maybe
                return true;
            }
            offset += option.GetLength();
        }
    }
    // Need to add UMP option
    unsigned int space = ipPkt.GetBufferLength() - ipPkt.GetLength();
    if (space < 8)
    {
        PLOG(PL_ERROR, "Smf::Interface::SetUMPOption(): insufficent buffer space available!\n");
        return false;
    }
    char* payloadPtr = (char*)ipPkt.AccessPayload();
    unsigned int payloadLen = ipPkt.GetPayloadLength();
    memmove(payloadPtr + 8, payloadPtr, payloadLen);
    ProtoPktUMP ump;
    char* ptr = (char*)ipPkt.AccessBuffer(20 + offset);
    ump.InitIntoBuffer(ptr, 8);
    ump.SetSequence(ump_sequence++);
    ASSERT(ProtoAddress::IPv4 == ip_addr.GetType());
    ump.SetSrcAddr(ip_addr);
    unsigned int headerLen = ipPkt.GetHeaderLength();
    headerLen += 8;
    ipPkt.SetHeaderLength(headerLen);
    ipPkt.SetTotalLength(headerLen + payloadLen);
    ipPkt.CalculateChecksum();  // TBD - the delta could be done, maybe
    return true;
}  // end Smf::Interface::SetUMPOption()


#ifdef ELASTIC_MCAST
void Smf::Interface::PruneUpstreamHistory(unsigned int currentTick)
{
    MulticastFIB::UpstreamHistoryTable::Iterator tablerator(upstream_history_table);
    MulticastFIB::UpstreamHistory* upstreamHistory;
    while (NULL != (upstreamHistory = tablerator.GetNextItem()))
    {
        unsigned int idleCount = upstreamHistory->GetIdleCount();
        unsigned int age = upstreamHistory->Age(currentTick);
        if ((age >= REPAIR_AGE_MAX) || (idleCount >= REPAIR_IDLE_MAX))
        {
            // TBD - leave this for the PruneUpstreamHistory() to do???
            RemoveUpstreamHistory(*upstreamHistory);
            delete upstreamHistory;
        }
    }
}  // end Smf::Interface::PruneUpstreamHistory()
#endif // ELASTIC_MCAST

Smf::Interface::Associate* Smf::Interface::FindAssociate(unsigned int ifIndex)
{
    AssociateList::Iterator iterator(assoc_target_list);
    Associate* assoc;
    while (NULL != (assoc = iterator.GetNextItem()))
    {
        if (ifIndex == assoc->GetInterface().GetIndex())
            return assoc;
    }
    return NULL;
}  // end Smf::Interface::FindAssociate()

Smf::Interface::Associate::Associate(InterfaceGroup& ifaceGroup, Interface& iface)
  : iface_group(ifaceGroup), target_iface(iface)
{
}

Smf::Interface::Associate::~Associate()
{
}

Smf::InterfaceGroup::InterfaceGroup(const char* groupName)
 : push_src(NULL), is_template(false),
   forwarding_mode(RELAY), relay_type(CF),
   resequence(false), is_tunnel(false),
   elastic_mcast(false), elastic_ucast(false), use_etx(false), adaptive_routing(false)
{
    strncpy(group_name, groupName, IF_GROUP_NAME_MAX + IF_NAME_MAX+1);
    group_name[IF_GROUP_NAME_MAX + IF_NAME_MAX + 1] = '\0';
    group_name_bits = strlen(group_name) << 3;
}

Smf::InterfaceGroup::~InterfaceGroup()
{
    iface_list.Empty();
    push_src = NULL;
}


void Smf::InterfaceGroup::SetElasticMulticast(bool state)
{
    elastic_mcast = state;
#ifdef ELASTIC_MCAST
    // Mark every current member before the elastic command collects
    // memberships. That walk can return early, and "show interface"
    // would otherwise leave the remaining members as Flood.
    if (state)
    {
        InterfaceList::Iterator ifaceIterator(iface_list);
        Interface* iface;
        while (NULL != (iface = ifaceIterator.GetNextItem()))
            iface->SetElasticMulticast(true);
    }
#endif // ELASTIC_MCAST
}  // end Smf::InterfaceGroup::SetElasticMulticast()

void Smf::InterfaceGroup::SetAdaptiveRouting(bool state)
{
    adaptive_routing = state;
}  // end Smf::InterfaceGroup::SetElasticMulticast()

void Smf::InterfaceGroup::SetETX(bool state)
{
    if (state == use_etx) return;  // no change
    use_etx = state;
    InterfaceList::Iterator ifaceIterator(iface_list);
    Interface* iface;
    while (NULL != (iface = ifaceIterator.GetNextItem()))
    {
        iface->SetETX(state);
    }
}  // end Smf::InterfaceGroup::SetETX(bool state)

void Smf::InterfaceGroup::SetElasticUnicast(bool state)
{
    if (state == elastic_ucast) return;  // no change
    elastic_ucast = state;
    InterfaceList::Iterator ifaceIterator(iface_list);
    Interface* iface;
    while (NULL != (iface = ifaceIterator.GetNextItem()))
    {
        if (state)
            iface->IncrementUnicastGroupCount();
        else
            iface->DecrementUnicastGroupCount();
    }
}  // end Smf::InterfaceGroup::SetElasticUnicast()

Smf::Smf(ProtoTimerMgr& timerMgr)
 : timer_mgr(timerMgr), hash_algorithm(NULL), ihash_only(true),
   idpd_enable(true), use_window(false),
   relay_enabled(false), relay_selected(false),
   delay_time(0), hash_stash(1024),
   update_age_max(DEFAULT_AGE_MAX), current_update_time(0),
   selector_list_len(0), neighbor_list_len(0),
   recv_count(0), mrcv_count(0), dups_count(0), asym_count(0), fwd_count(0),
   vrf_list(), vrf_policies(), with_FRR(false)
{
    delay_relay_off_timer.SetInterval(delay_time);
    delay_relay_off_timer.SetListener(this,&Smf::OnDelayRelayOffTimeout);
    prune_timer.SetInterval((double)PRUNE_INTERVAL);
    prune_timer.SetRepeat(-1);
    prune_timer.SetListener(this, &Smf::OnPruneTimeout);

#ifdef ELASTIC_MCAST
    unreliable_tos = 0;
#endif // ELASTIC_MCAST

    memset(dscp, 0, 256);
}

Smf::~Smf()
{
    if (prune_timer.IsActive())
        prune_timer.Deactivate();
    iface_list.Destroy();
    iface_group_list.Destroy();
}

bool Smf::Init()
{
    if (!ip4_seq_mgr.Init(16))
    {
        PLOG(PL_ERROR, "Smf::Init() error: IPv4 sequence mgr init failure\n");
        return false;
    }
    if (!ip6_seq_mgr.Init(16))
    {
        PLOG(PL_ERROR, "Smf::Init() error: IPv6 sequence mgr init failure\n");
        return false;
    }
#ifdef ELASTIC_MCAST
    time_ticker.Reset();
#endif // ELASTIC_MCAST
    timer_mgr.ActivateTimer(prune_timer);
    return true;
}  // end Smf::Init()

bool Smf::SetHashAlgorithm(SmfHash::Type hashType, bool internalHashOnly)
{
    SmfHash* hashAlgorithm = NULL;
    switch (hashType)
    {
        case SmfHash::NONE:
            break;
        case SmfHash::CRC32:
            hashAlgorithm = new SmfHashCRC32;
            break;
        case SmfHash::MD5:
            hashAlgorithm = new SmfHashMD5;
            break;
        case SmfHash::SHA1:
            hashAlgorithm = new SmfHashSHA1;
            break;
       default:
            PLOG(PL_ERROR, "Smf::SetHashAlgorithm() error: unsupported hash algorithm\n");
            return false;
    }
    if ((SmfHash::NONE != hashType) && (NULL == hashAlgorithm))
    {
        PLOG(PL_ERROR, "Smf::SetHashAlgorithm() error: unable to allocate SmfHash instance: %s\n", GetErrorString());
        return false;
    }
    if (NULL != hash_algorithm) delete hash_algorithm;
    hash_algorithm = hashAlgorithm;
    use_window = (SmfHash::NONE != hashType) ?  false : use_window;
    ihash_only = internalHashOnly;
    return true;
}  // end Smf::SetHashAlgorithm()

Smf::InterfaceGroup* Smf::AddInterfaceGroup(const char* groupName)
{
    InterfaceGroup* ifaceGroup = new InterfaceGroup(groupName);
    if (NULL == ifaceGroup)
    {
        PLOG(PL_ERROR, "Smf::AddInterfaceGroup() new InterfaceGroup error: %s\n", GetErrorString());
        return NULL;
    }
    if (!iface_group_list.Insert(*ifaceGroup))
    {
        PLOG(PL_ERROR, "Smf::AddInterfaceGroup() error: unable to add group to iface_group_list\n");
        return NULL;
    }
    return ifaceGroup;
}  // end Smf::AddInterfaceGroup()

void Smf::DeleteInterfaceGroup(InterfaceGroup& ifaceGroup)
{
    // Remove all interfaces for given group and remove/delete group
    Smf::InterfaceGroup::Iterator ifacerator(ifaceGroup);
    Smf::Interface* iface;
    while (NULL != (iface = ifacerator.GetNextItem()))
    {
        ifaceGroup.RemoveInterface(*iface);
        if (!IsInGroup(*iface))
        {
            DeleteInterface(iface); // It's not in any other groups, so deactivate / delete it
        }
        else
        {
            SyncElasticFlag(*iface);
        }
    }
    iface_group_list.Remove(ifaceGroup);
    delete &ifaceGroup;
}  // end Smf::DeleteInterfaceGroup()

void Smf::SyncElasticFlag(Interface& iface)
{
#ifdef ELASTIC_MCAST
    InterfaceGroupList::Iterator iterator(iface_group_list);
    InterfaceGroup* ifaceGroup;
    while (NULL != (ifaceGroup = iterator.GetNextItem()))
    {
        if (ifaceGroup->GetElasticMulticast() && ifaceGroup->Contains(iface))
            return;
    }
    iface.SetElasticMulticast(false);
#else
    (void)iface;
#endif // ELASTIC_MCAST
}  // end Smf::SyncElasticFlag()

Smf::Interface *Smf::AddInterface(unsigned int ifIndex, const char *ifName)
{
    Interface* iface = GetInterface(ifIndex);
    if (NULL == iface)
    {
        iface = new Interface(ifIndex, ifName);
        if (NULL == iface)
        {
            PLOG(PL_ERROR, "Smf::AddInterface() new Smf::Interface error: %s\n", GetErrorString());
            return NULL;
        }
        if (!iface->Init(use_window))
        {
            PLOG(PL_ERROR, "Smf::AddInterface() Smf::Interface initialization error: %s\n", GetErrorString());
            delete iface;
            return NULL;
        }
        iface_list.Insert(*iface);
        // TBD -Initialize interface parameters to defaults
    }
    return iface;
}  // end Smf::AddInterface()

Smf::Interface* Smf::FindInterfaceByName(const char* ifName)
{
    if ((NULL == ifName) || ('\0' == *ifName))
        return NULL;
    InterfaceList::Iterator iterator(iface_list);
    Interface* iface;
    while (NULL != (iface = iterator.GetNextItem()))
    {
        if (0 == strcmp(iface->GetNameStr(), ifName))
            return iface;
    }
    return NULL;
}  // end Smf::FindInterfaceByName()

bool Smf::RekeyInterface(Interface& iface, unsigned int newIndex)
{
    if (iface.GetIndex() == newIndex)
        return true;

    InterfaceGroup* groups[64];
    unsigned int groupCount = 0;
    InterfaceGroupList::Iterator grouperator(iface_group_list);
    InterfaceGroup* group;
    while (NULL != (group = grouperator.GetNextItem()))
    {
        if (!group->Contains(iface))
            continue;
        if (groupCount < 64)
            groups[groupCount++] = group;
    }

    iface_list.Remove(iface);
    for (unsigned int i = 0; i < groupCount; i++)
        groups[i]->RemoveInterface(iface);

    iface.SetIndex(newIndex);
    if (!iface_list.Insert(iface))
    {
        PLOG(PL_ERROR, "Smf::RekeyInterface() error: unable to reinsert iface \"%s\" as index %u\n",
             iface.GetNameStr(), newIndex);
        return false;
    }
    for (unsigned int i = 0; i < groupCount; i++)
        groups[i]->AddInterface(iface);
    return true;
}  // end Smf::RekeyInterface()

void Smf::RemoveInterface(unsigned int ifIndex)
{
    Interface* iface = GetInterface(ifIndex);
    if (NULL == iface) return;
    RemoveInterface(iface);
}  // end Smf::RemoveInterace(by index)

void Smf::RemoveInterface(Interface* iface)
{
    InterfaceGroupList::Iterator iterator(iface_group_list);
    InterfaceGroup* ifaceGroup;
    while (NULL != (ifaceGroup = iterator.GetNextItem()))
    {
        if (ifaceGroup->Contains(*iface))
        {
            ifaceGroup->RemoveInterface(*iface);
            if (!ifaceGroup->IsTemplateGroup() && (ifaceGroup->GetPushSource() == iface))
            {
                // Remove all interfaces from this PUSH group
                // (it it's not a template group)
                InterfaceGroup::Iterator ifacerator(*ifaceGroup);
                Interface* dstIface;
                while (NULL != (dstIface = ifacerator.GetNextInterface()))
                {
                    ifaceGroup->RemoveInterface(*dstIface);
                    // If dstIface is no other group, delete it
                    if (!IsInGroup(*dstIface))
                        DeleteInterface(dstIface);
                }
            }
            if (ifaceGroup->IsEmpty() && !ifaceGroup->IsTemplateGroup())
            {
                PLOG(PL_DEBUG, "Smf::RemoveInterface() deleting interface group \"%s\"\n", ifaceGroup->GetName());
                iface_group_list.Remove(*ifaceGroup);
                delete ifaceGroup;
            }
        }
    }
    DeleteInterface(iface);
}  // end Smf::RemoveInterface()

void Smf::DeleteInterface(Interface* iface)
{
    // These properly shutdown the interface
    if (NULL != iface)
    {
        iface_list.Remove(*iface);
        // Remove interface index/address from our InterfaceInfoTable
        iface_info_table.RemoveIndex(iface->GetIndex());
        delete iface;
    }
}  // end Smf::DeleteInterface()


Smf::DpdType Smf::GetIPv6PktID(ProtoPktIPv6&   ip6Pkt,      // input
                               char*           flowId,      // output
                               unsigned int*   flowIdSize,  // input/output, in bits
                               char*           pktId,       // output
                               unsigned int*   pktIdSize)   // input/output, in bits
{
    ProtoPktIP::Protocol nextHeader = ip6Pkt.GetNextHeader();
    unsigned int extHeaderLength = 0;
    if (ProtoPktIP::IsExtension(nextHeader))//(ip6Pkt.HasExtendedHeader())
    {
        // Hey, it might have the hop-by-hop option header, let's iterate and see
        ProtoPktIPv6::Extension::Iterator extIterator(ip6Pkt);
        ProtoPktIPv6::Extension ext;
        while (extIterator.GetNextExtension(ext))
        {
            switch (ext.GetType())
            {
                case ProtoPktIP::HOPOPT:
                {
                    // OK, found hop-by-hop option header, now search for SMF-DPD option
                    ProtoPktIPv6::Option::Iterator optIterator(ext);
                    ProtoPktIPv6::Option opt;
                    while (optIterator.GetNextOption(opt))
                    {
                        if (ProtoPktIPv6::Option::SMF_DPD == opt.GetType())
                        {
                            ProtoPktDPD dpdOpt;
                            if (dpdOpt.InitFromBuffer(opt.AccessBuffer(), opt.GetLength()))
                            {
                                // flowId == srcAddr:dstAddr[:taggerIdStuff]" (256 + "taggerIdStuff" bits)
                                // Note: we're not including "protocol" as mentioned in the current SMF
                                //       draft snapshot 19 Sept 2007
                                ASSERT(*flowIdSize >= 256);
                                memcpy(flowId, ip6Pkt.GetSrcAddrPtr(), 16+16);
                                *flowIdSize = (128 + 128);  // in bits
                                DpdType dpdType;
                                if (!dpdOpt.HasHAV())
                                {
                                    // Is there a "taggerId"? If so, add to "flowId"
                                    if (ProtoPktDPD::TID_NULL != dpdOpt.GetTaggerIdType())
                                    {
                                        unsigned int taggerIdLength = dpdOpt.GetTaggerIdLength();
                                        memcpy(flowId+32, opt.GetData(), 1 + taggerIdLength);
                                        *flowIdSize += (8 + (taggerIdLength << 3));
                                    }
                                    dpdType = DPD_SMF_I;
                                }
                                else
                                {
                                    dpdType = DPD_SMF_H;
                                }
                                // Note: Normally the SMF HAV will be used when the H-DPD
                                //       technique is used.  This ("GetIPv6PktID()") code
                                //       doesn't typically apply when "nrlsmf" is using H-DPD
                                //       So we assume, pktId == (8*havLength) bits of
                                //       SMF hash assist value in that case
                                //       (GetPktIdLength() gives us the havLength when
                                //        the H-bit is set)
                                //
                                //  So, in either case, pktId = (8*pktIdLength) bits
                                ASSERT(*pktIdSize >= (unsigned int)(dpdOpt.GetPktIdLength() << 3));
                                *pktIdSize = dpdOpt.GetPktIdLength();
                                memcpy(pktId, dpdOpt.GetPktId(), *pktIdSize);
                                *pktIdSize <<= 3;  // convert from bytes to bits
                                return dpdType;
                            }
                            else
                            {
                                PLOG(PL_ERROR, "Smf::GetIPv6PktID() error: bad SMF_DPD header option\n");
                                return DPD_NONE;
                            }
                        }
                    }
                    break;
                }
                case ProtoPktIP::FRAG:
                {
                    ProtoPktFRAG frag;
                    if (frag.InitFromBuffer(ext.AccessBuffer(), ext.GetLength()))
                    {
                        // flowId == srcAddr:dstAddr (256 bits)
                        ASSERT(*flowIdSize >= 256);
                        memcpy(flowId, ip6Pkt.GetSrcAddrPtr(), 16+16);
                        *flowIdSize = (128 + 128);  // in bits
                        // pktId == 48 bits of ID: fragmentOffset:res:mf:identifier
                        ASSERT(*pktIdSize >= 48);
                        memcpy(pktId, frag.GetFragmentOffsetPtr(), 6);
                        *pktIdSize = (16 + 32);
                        return DPD_FRAG;
                    }
                    else
                    {
                        PLOG(PL_ERROR, "Smf::GetIPv6PktID() error: bad FRAG header!\n");
                        return DPD_NONE;;  // (TBD) return error condition?
                    }
                    break;
                }
                case ProtoPktIP::AUTH:
                {
                    ProtoPktAUTH ah;
		            if (ah.InitFromBuffer(ext.AccessBuffer(), ext.GetLength()))
                    {
                        // flowId == ipSecType:srcAddr:dstAddr:spi (296 bits)
                        ASSERT(*flowIdSize >= 328);
                        flowId[0] = AH;
                        memcpy(flowId+1, ip6Pkt.GetSrcAddrPtr(), 16+16);
                        memcpy(flowId+33, ah.GetSPIPtr(), 4);
                        *flowIdSize = (8 + 128 + 128 + 32);
                        // pktId == 32 bits of IPSec AH sequence no.
                        ASSERT(*pktIdSize >= 32);
                        memcpy(pktId, ah.GetSequencePtr(), 4);
                        *pktIdSize = 32;
                        return DPD_IPSEC;
                    }
		            else
                    {
                        PLOG(PL_ERROR, "Smf::GetIPv6PktID() error: bad AUTH header!\n");
                        return DPD_NONE;  // (TBD) return error condition?
                    }
                    break;
                }
                default:
                    break;
            }  // end switch (ext.GetType())
            extHeaderLength += ext.GetLength();
        }  // end while (extIterator.GetNextExtension(ext))
        // Only read from "ext" if an extension header was actually parsed
        if (0 != ext.GetBufferLength())
            nextHeader = ext.GetNextHeader();  // header _after_ extension headers (might be ESP)
    }  // end if (ip6Pkt.HasExtendedHeader())
    if (ProtoPktIP::ESP == nextHeader)
    {
        unsigned int espLength = ip6Pkt.GetPayloadLength() - extHeaderLength;
        ProtoPktESP esp;
        if (esp.InitFromBuffer(espLength, (char*)ip6Pkt.AccessPayload() + extHeaderLength, espLength))
        {
            // flowId == ipSecType:srcAddr:dstAddr:spi (296 bits)
            ASSERT(*flowIdSize >= 328);
            flowId[0] = ESP;
            memcpy(flowId+1, ip6Pkt.GetSrcAddrPtr(), 16+16);
            memcpy(flowId+33, esp.GetSPIPtr(), 4);
            *flowIdSize = (8 + 128 + 128 + 32);
            // pktId == 32 bits of IPSec ESP sequence no.
            ASSERT(*pktIdSize >= 32);
            memcpy(pktId, esp.GetSequencePtr(), 4);
            *pktIdSize = 32;
            return DPD_IPSEC;
        }
        else
        {
            PLOG(PL_ERROR, "Smf::GetIPv6PktID() error: bad ESP header!\n");
        }
    }
    return DPD_NONE;  // packet had no SMF, FRAG, or IPSEC header option
}  // end Smf::GetIPv6PktID()

// (pktId, pktIdLen, hbit, tidType, tidLen, tidValue)
bool Smf::InsertOptionDPD(ProtoPktIPv6&             ipv6Pkt,
                          const char*               pktId,
                          UINT8                     pktIdLength,  // in bytes
                          bool                      setHAV,
                          unsigned int*             optValueOffset,
                          ProtoPktDPD::TaggerIdType tidType,
                          UINT8                     tidLength,
                          const char*               taggerId)
{
    // (TBD) Maintain sequence space on a per src/dst basis instead of a global one
    // 1) Does the packet already have a hop-by-hop options header?
    if (ipv6Pkt.HasExtendedHeader())
    {
        ProtoPktIPv6::Extension::Iterator iterator(ipv6Pkt);
        ProtoPktIPv6::Extension ext;
        // HOP-BY-HOP options MUST be first extension if present!
        iterator.GetNextExtension(ext);
        if (ProtoPktIP::HOPOPT == ext.GetType())
        {

            // 1) Copy extension w/ any current hop-by-hop options
            UINT32 buffer[64];
            ProtoPktIPv6::Extension ext2(ProtoPktIP::HOPOPT, buffer, 64*sizeof(UINT32), false);
            if (!ext2.Copy(ext))
            {
                PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: incoming packet options header already too big\n");
                ASSERT(0);
                return false;
            }

            // 2) Do we already have an existing SMF_DPD option?
            bool hasSmfDpdOpt = false;
            ProtoPktIPv6::Option::Iterator opterator(ext2);
            ProtoPktIPv6::Option oldDpdOpt;
            while (opterator.GetNextOption(oldDpdOpt))
            {
                if (ProtoPktIPv6::Option::SMF_DPD == oldDpdOpt.GetType())
                {
                    hasSmfDpdOpt = true;
                    break;
                }
            }
            char optBuffer[32];
            ProtoPktDPD newDpdOpt(optBuffer, 32);
            ProtoPktDPD* dpdOpt = (hasSmfDpdOpt)?
                &newDpdOpt :
                static_cast<ProtoPktDPD*>(ext2.AddOption(ProtoPktIPv6::Option::SMF_DPD));

            // 3) Set our new SMF-DPD option attributes
            if (NULL == dpdOpt)
            {
                PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't fit SMF-DPD option into extension?!\n");
                return false;
            }
            if (setHAV)
            {
                // "pktId" is actually a HAV
                if (!dpdOpt->SetHAV(pktId, pktIdLength))
                {
                    PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't fit sequence into option space?!\n");
                    return false;
                }
            }
            else
            {
                if (ProtoPktDPD::TID_NULL != tidType)
                {
                    if (!dpdOpt->SetTaggerId(tidType, taggerId, tidLength))
                    {
                        PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't set taggerId?!\n");
                        return false;
                    }
                }
                else
                {

                    if (!dpdOpt->SetTaggerId(ProtoPktDPD::TID_NULL, NULL, 0))
                    {
                        PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't set TID_NULL taggerId?!\n");
                        return false;
                    }
                }
                if (!dpdOpt->SetPktId(pktId, pktIdLength))
                {
                    PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't fit sequence into option space?!\n");
                    return false;
                }
            }

            // 4) Replace oldDpdOpt with new one or pack the new one we added
            if (hasSmfDpdOpt)
            {
                // We're replacing the old one
                if (!ext2.ReplaceOption(oldDpdOpt, newDpdOpt))
                {
                    PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't replace SMF_DPD option?!\n");
                    return false;
                }
            }
            else
            {
                // We added a new option, so "Pack" and pad extended option header
                if (!ext2.Pack())
                {
                    PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't pack HOPOPT extension?!\n");
                    return false;
                }
            }

            // 5) Replace existing hop-by-hop option header with new one
            if (ipv6Pkt.ReplaceExtension(ext, ext2))
            {
                // Fill in byte offset of SMF_DPD option data (wr2 ipv6Pkt buffer) if it was requested
                if (NULL != optValueOffset)
                {
                    // Calculate offset within IPv6 packet of extension header
                    *optValueOffset = ((const char*)ext.GetBuffer() - (const char*)ipv6Pkt.GetBuffer());
                    // Add offset of DPD data wr2 extension header
                    *optValueOffset += (dpdOpt->GetHAV() - (const char*)ext2.GetBuffer());
                }
                return true;
            }
            else
            {
                PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't replace HOPOPT extension\n");
                return false;
            }
        }
    }
    // Insert new HOPOPT header extension w/ SMF_DPD option
    UINT32 buffer[64];  // plenty big to hold our new extension
    ProtoPktIPv6::Extension ext(ProtoPktIP::HOPOPT, buffer, 64*sizeof(UINT32), false);
    // Add SMF-DPD option (Use default "skip" unknown policy and immutable status)
    ProtoPktDPD* dpdOpt = static_cast<ProtoPktDPD*>(ext.AddOption(ProtoPktIPv6::Option::SMF_DPD));
    if (setHAV)
    {
        // "pktId" is actually a HAV
        if (!dpdOpt->SetHAV(pktId, pktIdLength))
        {
            PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't fit sequence into option space?!\n");
            return false;
        }
    }
    else
    {
        if (ProtoPktDPD::TID_NULL != tidType)
        {
            if (!dpdOpt->SetTaggerId(tidType, taggerId, tidLength))
            {
                PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't set taggerId?!\n");
                return false;
            }
        }
        else
        {

            if (!dpdOpt->SetTaggerId(ProtoPktDPD::TID_NULL, NULL, 0))
            {
                PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't set TID_NULL taggerId?!\n");
                return false;
            }
        }
        if (!dpdOpt->SetPktId(pktId, pktIdLength))
        {
            PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't fit sequence into option space?!\n");
            return false;
        }
    }
    // "pack" and pad our newly-created option header
    if (!ext.Pack())
    {
        PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't pack HOPOPT extension?!\n");
        return false;
    }
    // insert the new header extension into the IPv6 packet buffer
    if (!ipv6Pkt.PrependExtension(ext))
    {
        PLOG(PL_ERROR, "Smf::InsertOptionDPD() error: couldn't prepend packet w/ HOPOPT extension?!\n");
        return false;
    }
    // Fill in byte offset of SMF_DPD option data (wr2 ipv6Pkt buffer) if it was requested
    if (NULL != optValueOffset)
    {
        // Calculate offset within IPv6 packet of extension header
        // (Note we have put it first right after the 40 byte IPv6 header)
        *optValueOffset = 40;
        // Add offset of DPD data wr2 extension header
        *optValueOffset += (dpdOpt->GetHAV() - (const char*)ext.GetBuffer());
    }
    return true;
}  // end Smf::InsertOptionDPD()

bool Smf::ApplyHAV(ProtoPktIPv6& ipv6Pkt, char* hashResult, unsigned int* hashSize)
{
    // a) Compute hash
    ASSERT(NULL != hash_algorithm);
    hash_algorithm->ComputeHashIPv6(ipv6Pkt);
    unsigned int hashBytes = hash_algorithm->GetLength();
    memcpy(hashResult, hash_algorithm->GetValue(), hashBytes);
    // b) check hash history
    const char* flowId = (const char*)ipv6Pkt.GetSrcAddrPtr();
    unsigned int flowIdSize = 128;
    bool noHAV = true;
    UINT8 havValue = 0;  // (TBD) make HAV size parametric?
    unsigned int havOffset;
    // c) while (conflicting) add or incrementally change HAV ...
    while (hash_stash.IsDuplicate(current_update_time, flowId, flowIdSize, hashResult, hashBytes << 3))
    {
        if (noHAV)
        {
            if (!Smf::InsertOptionDPD(ipv6Pkt, (char*)&havValue, 1, true, &havOffset))
            {
                PLOG(PL_ERROR, "Smf::ApplyHAV() error: unable to mark IPv6 pkt for DPD ...\n");
                return false;
            }
            noHAV = false;
        }
        else
        {
             if (0xff == havValue)
             {
                 PLOG(PL_ERROR, "Smf::ApplyHAV() error: unable to set deconflicting HAV ...\n");
                 break;
             }
             havValue++;
             UINT8* havPtr = (UINT8*)ipv6Pkt.GetBuffer();
             *havPtr = (havValue | 0x80);  // the 0x80 sets the "h-bit"
        }
        hash_algorithm->ComputeHashIPv6(ipv6Pkt);
        memcpy(hashResult, hash_algorithm->GetValue(), hashBytes);
    }
    *hashSize = hashBytes << 3;
    return true;
}  // end Smf::ApplyHAV()

Smf::DpdType Smf::ResequenceIPv6(ProtoPktIPv6&   ipv6Pkt,     // input/output
                                 char*           flowId,      // output
                                 unsigned int*   flowIdSize,  // output, in bits
                                 char*           pktId,       // output
                                 unsigned int*   pktIdSize)   // output, in bits
{
    // Check to see if packet already has useful identifier for I-DPD or H-DPD
    Smf::DpdType dpdType = GetIPv6PktID(ipv6Pkt, flowId, flowIdSize, pktId, pktIdSize);

    // Possible IPv6 "resequencing" actions
    //
    // 1) I-DPD + hash : (idpd_enable = true, hashType != NONE, ihash_only = "true")
    //    a) Do I-DPD for everything (forwarders keep internal hash)
    //    b) Add SMF_DPD (w/ 'h-bit' cleared) to non-IPSec, non-FRAG pkts
    //
    // 2) I-DPD-only : (idpd_enable = true, hashType == NONE, ihash_only = "don't care")
    //    a) Do I-DPD for everything (no internal hash kept)
    //    b) Add SMF_DPD (w/ 'h-bit' cleared) to non-IPSec, non-FRAG pkts

    // 3) I-DPD - hash : (idpd_enable = true, hashType != NONE, ihash_only = "false")
    //    a) Do I-DPD for IPSec or FRAG, else H-DPD
    //    b) Add SMF_DPD::HAV (w/ 'h-bit' set) as needed to non-IPSec, non-FRAG pkts
    //
    // 4) H-DPD-only : (idpd_enable = false, hashType != NONE, ihash_only = "don't care")
    //    a) Do H-DPD for everything, using HAV except for IPSec packets
    //    b) Add SMF_DPD HAV as needed/possible to avoid hash (incl FRAG)
    //       (note: can't add HAV to IPSec packets)
    //
    // Note: i) "ihash_only" (internal hash only) means no H-DPD regardless of hashType
    //      ii) #1 is the default mode of operation
    //     iii) #1 and #2 equivalent here ...


    // This leads to 4 distinct cases:
    //
    // A) Add SMF_DPD identifier to non-IPSec, non-FRAG  (#1 and #2)
    //    idpd_enable && ((NONE == hashType) || ihash_only)

    // B) Add SMF_DPD HAV to non-IPSec, non-FRAG (#3)
    //    idpd_enable && (NONE != hashType) && !ihash_only

    // C) Add SMF_DPD HAV to non-IPSec (#4)
    //    !idpd_enable

    // D) Do nothing if none of the above apply

    if (!idpd_enable)
    {
        // Add SMF_DPD HAV as needed/possible to avoid hash (incl FRAG) (#4)
        // (note: can't add HAV to IPSec packets)
        if (DPD_IPSEC != dpdType)
        {
            if (!ApplyHAV(ipv6Pkt, pktId, pktIdSize))
            {
                PLOG(PL_ERROR, "Smf::ResequenceIPv6() error: unable to insert HAV!\n");
                return dpdType;
            }
            // flowId = 128 bits of IPv6 srcAddr
            memcpy(flowId, ipv6Pkt.GetSrcAddrPtr(), 16);
            *flowIdSize = 128;
            return DPD_SMF_H;
        }
    }
    else if ((SmfHash::NONE == GetHashType()) || ihash_only)
    {
        // Add SMF_DPD identifier to non-IPSec, non-FRAG  (#1 and #2)
        if (DPD_NONE == dpdType)
        {
            ProtoAddress dstAddr;
            ipv6Pkt.GetDstAddr(dstAddr);
            UINT16 pktSeq = IncrementIPv6LocalSequence(&dstAddr);
            pktSeq = htons(pktSeq);
            if (!InsertOptionDPD(ipv6Pkt, (char*)&pktSeq, 2))
            {
                PLOG(PL_ERROR, "Smf::ResequenceIPv6() error: unable to mark IPv6 pkt for DPD!\n");
                return DPD_NONE;
            }
            // flowId = 256 bits of IPv6 srcAddr::dstAddr
            memcpy(flowId, ipv6Pkt.GetSrcAddrPtr(), (2*16));
            *flowIdSize = (128+128);
            // pktId = 16 bits of SMF_DPD sequence info
            memcpy(pktId, &pktSeq, 2);
            *pktIdSize = 16;
            return DPD_SMF_I;
        }
    }
    else
    {
        // Add SMF_DPD HAV to non-IPSec, non-FRAG (#3)
        if ((DPD_IPSEC != dpdType) && (DPD_FRAG != dpdType))
        {
            if (!ApplyHAV(ipv6Pkt, pktId, pktIdSize))
            {
                PLOG(PL_ERROR, "Smf::ResequenceIPv6() error: unable to apply HAV!\n");
                return GetIPv6PktID(ipv6Pkt, flowId, flowIdSize, pktId, pktIdSize);
            }
            // flowId = 128 bits of IPv6 srcAddr
            memcpy(flowId, ipv6Pkt.GetSrcAddrPtr(), 16);
            *flowIdSize = 128;
            return DPD_SMF_H;
        }
    }
    return dpdType;
}  // end Smf::ResequenceIPv6()


// Return value here is the number of interfaces to which the packet should be forwarded
// (the "dstIfArray" is populated with the list of indices for those interfaces)
int Smf::ProcessPacket(ProtoPktIP&         ipPkt,          // input/output - the packet (may be modified)
                       const ProtoAddress& prevHopAddr,    // input - previous hop MAC addr (or IP addr if from tunnel iface)
                       const ProtoAddress& nextHopAddr,    // input - destination MAC addr (or IP addr if from tunnel iface)
                       Interface&          srcIface,       // input - Smf::Interface on which packet arrived
                       unsigned int        dstIfArray[],   // output - list of interface indices to which packet should be forwarded
                       unsigned int        dstIfArraySize, // input - size of "dstIfArray[]" passed in
                       ProtoPktETH&        ethPkt,         // input/output - the ethernet packet (need to make sure size is changed correctly
                       bool                outbound,       // boolean that equals true if this packet is originating from this node
                       bool*               recvDup)        // returned value set to "true" if this a duplicate reception
{
    if (NULL != recvDup) *recvDup = false;  // will be checked and set later as appropriate
    if (!prevHopAddr.IsValid())
        PLOG(PL_WARN, "Smf::ProcessPacket() warning: invalid prevHopAddr from ifIndex: %d!\n", srcIface.GetIndex());
    else
        PLOG(PL_DETAIL, "Smf::ProcessPacket() processing pkt from previous hop: %s recv'd on ifIndex: %d...\n",
                        prevHopAddr.GetHostString(), srcIface.GetIndex());
    srcIface.IncrementRecvCount();
    recv_count++;  // increment total IP packets recvd stat count

    // 1) Get IP protocol version
    unsigned char version = ipPkt.GetVersion();

    // 2) Get IP packet dst and src addresses, packet ID (for DPD),
    //    and ttl/hopLimit (and also decrement ttl/hopLimit for forwarding)
    ProtoAddress srcIp, dstIp;

    SmfVRF * vrf = vrf_list.GetVRFbyIfaceIndex(srcIface.GetIndex());

    char flowId[48];  // worst case is probably IPV6 <taggerID:srcAddr:dstAddr> w/ taggerID a IPv6 addr (3*128 bits)
    unsigned int flowIdSize = (48*8);
    char pktId[32];  // worst case 32-bits of ID plus 160 bits of hash
    const unsigned int PKT_ID_SIZE_MAX = 32*8; // in bits
    unsigned int pktIdSize = PKT_ID_SIZE_MAX;
    UINT8 ttl;
    // If this "srcIface" is a "tunnel" entrance, we will promiscuously forward
    // multicast packets without TTL adjustment
    bool is_tunnel = srcIface.IsTunnel();
    bool srcIfaceMarked = false;
#ifdef ADAPTIVE_ROUTING
    bool AR_mode = false;
    bool isARAck = false;
#endif // ADAPTIVE_ROUTING

#ifdef ELASTIC_MCAST
    // Lookup/compute current time for purposes of
    // elastic multicast token bucket update, etc
    // (We do it here, so it's once per packet, worst case.
    //  In the future, the packet capture time may be passed
    //  into this method so we won't have to do this here.)
    // This will wrap about every 4000 seconds for 32-bit unsigned int, but that's OK
    // since we use delta times only and our update timer has a short enough period
    bool nonDuplicate = false;  // will be set to 'true' if non-duplicate on any interface
    unsigned int currentTick = time_ticker.Update();
    UINT16 upstreamSeq = 0;
    MulticastFIB::UpstreamHistory* upstreamHistory =
        (srcIface.UseETX() && !outbound) ?
            GetUpstreamHistory(srcIface, ipPkt, upstreamSeq) :
            NULL;
     UINT16 nackCount = 0;
     if (NULL != upstreamHistory)
        nackCount = UpdateUpstreamHistory(currentTick, srcIface, *upstreamHistory, upstreamSeq);

#endif // ELASTIC_MCAST

    PLOG(PL_DETAIL, "Smf::ProcessPacket() processing pkt IP version %d ...\n", version);
    switch (version)
    {
        case 4:
        {
            // This section of code makes sure its a valid packet to forward
            // per Section 4.0 of draft-ietf-manet-smf-06
            ProtoPktIPv4 ipv4Pkt(ipPkt);
            ipv4Pkt.GetDstAddr(dstIp);
            ipv4Pkt.GetSrcAddr(srcIp);
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: Source = %s\n", srcIp.GetHostString());
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: Destination = %s.\n" , dstIp.GetHostString());
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: ID = %d.\n" , (UINT16)ipv4Pkt.GetID());
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: TOS = %d.\n" , (UINT16)ipv4Pkt.GetTOS());
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: Length = %d.\n" , (UINT16)ipv4Pkt.GetLength());
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): IPv4 Packet detected: FragmentOffset = %d.\n" , (UINT16)ipv4Pkt.GetFragmentOffset());
#ifdef ELASTIC_MCAST
            // EM control goes to the elastic group, or on mGRE to this
            // host (inner dest is the peer overlay). Other UDP to the
            // elastic port is data.
            bool elasticCtl = false;
            if ((ProtoPktIP::UDP == ipv4Pkt.GetProtocol()) &&
                (dstIp.HostIsEqual(ElasticAck::ELASTIC_ADDR) || IsOwnAddress(dstIp)))
            {
                ProtoPktUDP peekUdp;
                if (peekUdp.InitFromPacket(ipv4Pkt) &&
                    (peekUdp.GetDstPort() == ElasticAck::ELASTIC_PORT))
                    elasticCtl = true;
            }
#endif // ELASTIC_MCAST

            if (!dstIp.IsMulticast() && !GetUnicastEnabled() && !GetAdaptiveRouting()
#ifdef ELASTIC_MCAST
                && !elasticCtl
#endif // ELASTIC_MCAST
                )      // only forward multicast dst, unless unicast enabled
            {

                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping non-multicast IPv4 pkt\n");
                return 0;
            }
#ifdef ELASTIC_MCAST
            else if (elasticCtl ||
                     (dstIp.IsLinkLocal() &&
                      (!is_tunnel || dstIp.HostIsEqual(ElasticAck::ELASTIC_ADDR))))
#else
            else if (dstIp.IsLinkLocal() && !is_tunnel)  // don't forward if link-local dst
#endif // ELASTIC_MCAST
            {
#ifdef ELASTIC_MCAST
                // TBD - use non-link local address for ElasticMcast control messages so that ACK/NACK
                // message to enable assymmetric/non-reciprocal link topology support

                // Is this an ElasticMulticast ACK? (if so, notify controller)
                if (elasticCtl)
                {
                    ProtoPktUDP udpPkt;
                    if (udpPkt.InitFromPacket(ipv4Pkt))
                    {
                        ElasticMsg elasticMsg;
                        if (elasticMsg.InitFromBuffer(udpPkt.AccessPayload(), udpPkt.GetPayloadLength()))
                        {
                            switch(elasticMsg.GetType())
                            {
                                case ElasticMsg::ACK:
                                {
                                    ElasticAck elasticAck(elasticMsg);
                                    if (!elasticAck.IsValid())
                                    {
                                        PLOG(PL_ERROR, "Smf::ProcessPacket() error: invalid ElasticAck message\n");
                                        break;
                                    }
                                    Smf::Interface* upstreamIface = NULL;
                                    ProtoAddress upstreamAddr;
                                    UINT8 upstreamCount = elasticAck.GetUpstreamListLength();
                                    for (UINT8 i = 0; i < upstreamCount; i++)
                                    {
                                        if (elasticAck.GetUpstreamAddr(i, upstreamAddr))
                                        {
                                            // Use the upstreamAddr and possibly prevHopAddr to identify
                                            // the interface. The upstreamAddr may be ETH or IP
                                            unsigned int upstreamIndex;
                                            ProtoAddress::Type addrType = upstreamAddr.GetType();
                                            if (ProtoAddress::ETH == addrType)
                                            {
                                                // 1) If the upstreamAddr is a MAC addr we just look up the
                                                //    upstreamIndex from the the InterfaceInfoTable (Case A)
                                                upstreamIndex = GetInterfaceIndex(upstreamAddr);
                                                // As a backup, check to see if this ACK was destined to a
                                                // local MAC address (needed when ARP mediation is in play)
                                                if ((0 == upstreamIndex) && (ProtoAddress::ETH == nextHopAddr.GetType()))
                                                    upstreamIndex = GetInterfaceIndex(nextHopAddr);
                                                if (0 != upstreamIndex)
                                                    upstreamIface = GetInterface(upstreamIndex);
                                                if (NULL != upstreamIface)
                                                {
                                                    PLOG(PL_DEBUG, "Smf::ProcessPacket() EM_ACK mapped to Ethertype interface '%s'\n",
                                                                    upstreamIface->GetNameStr());
                                                }
                                            }
                                            else
                                            {
                                                // 2) If the upstreamAddr is an IP address, it is either
                                                // associated with an interface assigned to nrlsmf or is a
                                                // tunnel local endpoint address. If it is a tunnel, we need
                                                // to determine which type and which one ... (Case B3)
                                                if (((ProtoAddress::IPv4 == upstreamAddr.GetType()) &&
                                                     upstreamAddr.HostIsEqual(PROTO_ADDR_ANY)) ||
                                                    ((ProtoAddress::IPv6 == upstreamAddr.GetType()) &&
                                                     upstreamAddr.HostIsEqual(PROTO_ADDR_ANY6)))
                                                {
                                                    // 2a) It's an EM_ACK in reponse to a packet from an mGRE iface
                                                    // If it's for one our our mGRE interfaces, the srcIp
                                                    // should be in same subnet as address the mGRE iface addr
                                                    upstreamIndex = FindTunnelIndex(srcIp, upstreamAddr);
                                                    if (0 != upstreamIndex)
                                                        upstreamIface = GetInterface(upstreamIndex);
                                                    // The sender named no relay, so every
                                                    // neighbor gets this. Apply it only where
                                                    // the flow is relayed onto the tunnel.
                                                    if ((NULL != upstreamIface) &&
                                                        !RelaysFlowOnto(elasticAck, *upstreamIface))
                                                        upstreamIface = NULL;
                                                    if (NULL != upstreamIface)
                                                    {
                                                        PLOG(PL_DEBUG, "Smf::ProcessPacket() EM_ACK mapped to mGRE interface '%s'\n",
                                                                        upstreamIface->GetNameStr());
                                                    }
                                                }
                                                else if ((0 != (upstreamIndex = GetTunnelIndex(srcIp, upstreamAddr))) &&
                                                          (NULL != (upstreamIface = GetInterface(upstreamIndex))))
                                                {
                                                    // 2b) It's an EM_ACK in reponse to a packet from a P2P GRE tunnel where
                                                    //     upstream/src addrs == tunnel local/remote endpoint addrs (Case B2)
                                                    PLOG(PL_DEBUG, "Smf::ProcessPacket() EM_ACK mapped to GRE interface '%s'\n",
                                                                    upstreamIface->GetNameStr());
                                                }
                                                else if ((0 != (upstreamIndex = FindInterfaceByLocalEndpoint(upstreamAddr))) &&
                                                         (NULL != (upstreamIface = GetInterface(upstreamIndex))))
                                                {
                                                    // 2c) mGRE: ACK upstream is our tunnel local (or overlay IP)
                                                    PLOG(PL_DEBUG, "Smf::ProcessPacket() EM_ACK mapped to local endpoint interface '%s'\n",
                                                                    upstreamIface->GetNameStr());
                                                }
                                                else if ((0 != (upstreamIndex = GetInterfaceIndex(upstreamAddr))) &&
                                                         (NULL != (upstreamIface = GetInterface(upstreamIndex))))
                                                {
                                                    // It's an EM_ACK in response to an EM_ADV sent on upstreamIface (Case B1)
                                                    PLOG(PL_DEBUG, "Smf::ProcessPacket() EM_ACK mapped to interface '%s'\n",
                                                                    upstreamIface->GetNameStr());
                                                }
                                                // else not for me
                                            }  // end if (elasticAck.GetUpstreamAddr(i, upstreamAddr))
                                            if (NULL != upstreamIface)
                                            {
                                                // TBD - prevHopAddr here will need to be replaced in the future
                                                // using previous hop addr embedded in EM_ACK for asymm support
                                                mcast_controller->HandleAck(elasticAck, upstreamIface, srcIp, prevHopAddr);
                                            }
                                            // else // else not for me
                                        }
                                    } // end for (UINT8 i = 0; i < upstreamCount
                                    // ACK arrived on a GRE device and matched no tunnel local
                                    // or interface address above. A GRE ACK can reach every
                                    // neighbor on the tunnel (multicast-group remote, or a
                                    // sender that could not resolve its relay), so apply it
                                    // here only when it names this host (an address on any of
                                    // its interfaces: an external GRE device may have no
                                    // mapped tunnel local), or names no relay and this host
                                    // forwards the flow onto the tunnel.
                                    if ((NULL == upstreamIface) &&
                                        (srcIface.IsGRE() || srcIface.IsKernelGre()) &&
                                        AckNamesThisHost(elasticAck, srcIface))
                                        mcast_controller->HandleAck(elasticAck, &srcIface, srcIp, prevHopAddr);
                                    break;
                                }
                                case ElasticMsg::ADV:
                                {
                                    // TBD - validate this interface is in an elastic multicast interface group
                                    //        also validate this interface is relay enabled ...
                                    // Note that multiple ElasticAdv messages may be bundled in a single UDP packet payload
                                    char* buffer = (char*)udpPkt.AccessPayload();
                                    unsigned int bufferIndex = 0;
                                    unsigned int bufferLen = udpPkt.GetPayloadLength();
                                    ElasticAdv elasticAdv;
                                    while (bufferIndex < bufferLen)
                                    {
                                        if (!elasticAdv.InitFromBuffer(buffer + bufferIndex, bufferLen - bufferIndex))
                                        {
                                            PLOG(PL_ERROR, "Smf::ProcessPacket() error: invalid ElasticAdv message\n");
                                            break;
                                        }
                                        if (0 == elasticAdv.GetLength())
                                        {
                                            PLOG(PL_ERROR, "Smf::ProcessPacket() error: zero-length ElasticAdv message\n");
                                            break;
                                        }
                                        HandleAdv(currentTick, elasticAdv, srcIface, prevHopAddr, srcIp, upstreamHistory);
                                        bufferIndex += elasticAdv.GetLength();
                                    }
                                    break;
                                }
                                case ElasticMsg::NACK:
                                {
                                    // NACKs are handled by the forwarding plane (i.e. here)
                                    ElasticNack elasticNack(elasticMsg);
                                    ProtoAddress upstreamAddr;
                                    elasticNack.GetUpstreamAddress(upstreamAddr);
                                    SmfCache* cache = cache_table.FindQueue(upstreamAddr);
                                    if (GetDebugLevel() >= PL_DEBUG)
                                    {
                                        PLOG(PL_DEBUG, "Smf::ProcessPacket(): received EM_NACK for upstream %s", upstreamAddr.GetHostString());
                                        PLOG(PL_ALWAYS, " from %s (cache:%p) ...\n", srcIp.GetHostString(), cache);
                                    }
                                    if (NULL != cache)
                                    {
                                        // It's for me.  Yay!
                                        Interface* iface = reinterpret_cast<Interface*>(cache->GetUserData());
                                        UINT16 seqIndex = elasticNack.GetSeqStart();
                                        UINT16 seqStop = elasticNack.GetSeqStop();
                                        INT16 seqDelta = seqStop - seqIndex;
                                        ProtoTime currentTime;
                                        currentTime.GetCurrentTime();
                                        while (seqDelta >= 0)
                                        {
                                            SmfIndexedPacket* pkt = cache->FindPacket(seqIndex);
                                            if (NULL != pkt) // Resend frame
                                            {
                                                double pktAge = currentTime - pkt->GetTimestamp();
                                                double retransWindow = iface->GetRepairWindow();
                                                if ((retransWindow <= 0.0) || (pktAge <= retransWindow))
                                                {
                                                    if (output_mechanism->SendFrame(iface->GetIndex(), (char*)pkt->GetBuffer(), pkt->GetLength()))
                                                        iface->IncrementRetransmissionCount();
                                                }
                                                // The current very simple ARQ only allows one retransmision per packet so
                                                // we remove it from the cache
                                                cache->RemovePacket(*pkt);
                                                indexed_pkt_pool.Put(*pkt);
                                            }
                                            seqIndex++;
                                            seqDelta--;
                                        }
                                    }
                                    break;
                                }
                                default:
                                    PLOG(PL_WARN, "Smf::ProcessPacket() warning: invalid elastic message type\n");
                                    break;
                            }
                        }
                        else
                        {
                            PLOG(PL_WARN, "Smf::ProcessPacket() warning: invalid elastic message from src %s\n",
                                 srcIp.GetHostString());
                        }
                    }
                    else
                    {
                        // 224.0.0.0/24 (and 169.254/16) UDP that is not EM port 5555,
                        // e.g. mDNS/LLMNR. Not an elastic parse failure.
                        PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping non-elastic link-local UDP from src %s\n",
                             srcIp.GetHostString());
                    }
                }
                // TBD - Mark the relay status of UpstreamHistory instances and only send NACKs
                //       to active upstreams??? The potential problem is this is reliable EM-ADV,
                //       and most notably reliable EM-ACK, would be compromised?  Also does NACKing
                //       EM-ADV create a problem with out-of-order AM-ADV delivery or even really add value?
                if (srcIface.IsReliable() && (0 != nackCount))
                {
                    SendNack(srcIface, *upstreamHistory, upstreamSeq, nackCount);
                    PLOG(PL_DEBUG, "Smf::ProcessPacket() sent NACK after EM control message received from %s\n", upstreamHistory->GetAddress().GetHostString());
                }
#endif // ELASTIC_MCAST
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping link-local IPv4 pkt\n");
                return 0;
            }
            else
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket(): Non-link-local packet\n" );
            }

#ifdef ADAPTIVE_ROUTING
            // This section of the code handles acknowledgement packets, since they require no further processing.
            // TBD - separate ADAPTIVE_ROUTING code from ELASTIC_MCAST code !!!

             // Is this an ACK? (if so, notify controller)
                // ACKS are always udp packets, so
                // first, check for UDP
            if (ProtoPktIP::UDP == ipv4Pkt.GetProtocol())
            {
                ProtoPktUDP udpPkt;
                SmartPkt smartPkt;      // This is because we dont know if its an ACK or a Data packet
                // check for smart packet
                if (udpPkt.InitFromPacket(ipv4Pkt) &&
                    (udpPkt.GetDstPort() == SmartPkt::ADAPTIVE_PORT) &&
                    (ipv4Pkt.GetTOS() >>2 >= SmartPkt::ADAPTIVE_DSCP_MIN && ipv4Pkt.GetTOS() >> 2 <= SmartPkt::ADAPTIVE_DSCP_MAX) &&
                    (smartPkt.initFromBuffer(udpPkt.AccessPayload(), udpPkt.GetPayloadLength())))
                {
                    // Check to see if the packet is an ACK
                    if (smartPkt.isAck())
                    {

                        isARAck=true;
                        PLOG(PL_DEBUG, "Smf::ProcessPacket(): IPv4 Packet detected: Acknowledgement\n" );
                            // If it is, recast it from a SmartPacket to a SmartAck.
                        PLOG(PL_DEBUG, "   Buffer Lengths: eth = %d, ip = %d, ipv4 = %d, udp = %d\n", ethPkt.GetBufferLength(),ipPkt.GetBufferLength(), ipv4Pkt.GetBufferLength(), udpPkt.GetBufferLength() );
                        SmartAck smartAck(udpPkt.AccessPayload(), ipv4Pkt.GetBufferLength());

                        if (!IsOwnAddress(dstIp))
                        {
                            if (smart_controller->AsymmetricMode) // forward
                            {
                                PLOG(PL_DEBUG, "   Not for me, but asym mode\n" );
                                // Mark Packet... Then ignore? Until the end.
                                if (smartAck.flagIsSet(SmartPkt::FLAG_BCAST))
                                {
                                    PLOG(PL_DEBUG,  "   Broadcast\n" );
                                    // DPD -- does this happen later?

                                    // Mark Packet.
                                    unsigned int dataLen = 0;
                                     // Shift the memory contents in the buffer to the right by 4 bytes (for an extra address) in the SmartPkt header.
                                    //memmove((char *)payloadPtr + 4, (char *)payloadPtr, dataLen);
                                    // Add the extra node to the path
                                    smartAck.appendNodeToPath(srcIface.GetInterfaceAddress());
                                    PLOG(PL_DEBUG, "   HandleAck: PathLength: %d\n", smartAck.getPathLength());
                                    PLOG(PL_DEBUG, "   HandleAck: Path: ");
                                    ProtoAddress tempAddr;
                                    for (int i = 0; i < smartAck.getPathLength(); i++)
                                    {
                                        smartAck.getPathNodeAt(i, tempAddr);
                                        if (GetDebugLevel() >= PL_DEBUG)
                                        {
                                            PLOG(PL_ALWAYS, "%s, ", tempAddr.GetHostString());
                                        }

                                    }
                                    if (GetDebugLevel() >= PL_DEBUG) PLOG(PL_ALWAYS, "\n");
                                    udpPkt.SetPayloadLength(udpPkt.GetPayloadLength()+8);
                                    ipv4Pkt.SetPayloadLength(udpPkt.GetLength());
                                    ipPkt.SetLength(ipv4Pkt.GetLength());
                                    // Reduce TTL (this should automatically happen)
                                    ProtoAddress bMAC;  // use broadcast ETH address for now
                                    bMAC.ResolveEthFromString("ff:ff:ff:ff:ff:ff"); // Set the mac address to the broadcast mac.
                                    ethPkt.SetDstAddr(bMAC);
                                    // Update metrics
                                    ethPkt.SetPayloadLength(ipPkt.GetLength());

                                }
                                else // This ack is not for me, and its a unicast ack meaning there is a path.
                                {
                                    PLOG(PL_DEBUG, "   Unicast\n" );
                                    // if you're not on the path, you must drop ACK.
                                    if(!smartAck.pathContains(srcIface.GetInterfaceAddress()))
                                    {
                                            PLOG(PL_DEBUG, "   I wasn't supposed to get this ack\n" );
                                            return -1;
                                    }
                                    PLOG(PL_DEBUG, "   On ACK path\n" );
                                    // otherwise we're on the path, which means we should forward ack.
                                    ProtoAddress nextHopMac;
                                    if(!smartAck.getNextAddress(srcIface.GetInterfaceAddress(),nextHopMac))
                                    {

                                        PLOG(PL_ERROR, "Smf::ProcessPacket(): Cannot forward ACK, bad path\n" );
                                        return -1;
                                    }
                                    ethPkt.SetDstAddr(nextHopMac);
                                    MulticastFIB::UpstreamRelayList relay_list = smart_controller->accessDownstreamRelayList();
                                    MulticastFIB::UpstreamRelay * nextHopRelay_ptr = (MulticastFIB::UpstreamRelay *)relay_list.FindUpstreamRelay(nextHopMac);
                                    ethPkt.SetSrcAddr(nextHopRelay_ptr->GetAddress());
                                    output_mechanism->SendFrame(nextHopRelay_ptr->GetInterfaceIndex(), (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
                                    return 0;
                                }
                            }
                            else //if we're in symmetric mode, and we get an ack thats not for us
                            {
                                PLOG(PL_DEBUG, "   Dropping ACK due to being in symmetric mode, and getting an ack thats not for us.");
                                return -1; //drop
                            }
                        } // end if not our address
                        // Here, the ack is for us... we keep going with isARAck marked.

                    }
                    else if (smartPkt.isAd())
                    {
                        PLOG(PL_DEBUG, "Smf::ProcessPacket(): IPv4 Packet detected: Return Path Advertisement\n" );
                        SmartPathAd smartAd(udpPkt.AccessPayload(), udpPkt.GetPayloadLength());
                        smart_controller->HandlePathAdvertisement(smartAd, srcIp);
                        return 0; // No forward
                    }
                    else
                    {
                        // This is not an ACK. Mark Packet (after dpd)
                        PLOG(PL_DETAIL, "Smf::ProcessPacket() IpV4 SmartDataPkt Received\n");
                    }
                }
                else
                {
                    PLOG(PL_WARN, "Smf::ProcessPacket() warning: invalid ADAPTIVE ACK\n");
                }
            }
            else
            {
                PLOG(PL_WARN, "Smf::ProcessPacket() this packet is NOT a UDP Packet\n");
            }

#endif // ADAPTIVE_ROUTING
            // don't forward locally-generated packets // unless unicast enabled
            if (!outbound && IsOwnAddress(srcIp)) // && (dstIp.IsMulticast() || !GetUnicastEnabled()))
            {
                // Locally generated packet
                PLOG(PL_DEBUG, "Smf::ProcessPacket() skipping locally-generated IPv4 pkt\n");
                if (NULL != recvDup) *recvDup = true; // so we don't receive our own unicast packets unnecessarily
                return 0;
            }
            else if (srcIp.IsLinkLocal() && !is_tunnel && !outbound)  // don't forward if link-local src
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping link-local sourced IPv4 pkt\n");
                return 0;
            }

            // This section of code implements the checks for I-DPD for IPv4 packets
            // per Section 5.2.2 of draft-ietf-manet-smf-06
            // It sets the "flowId" (pktId context) and "pktId" appropriately
            // depending upon the type of packet (i.e., fragment, IPSec, etc)
            if (!idpd_enable)
            {
                // Assume H-DPD and set flowId accordingly
                // flowId == protocol:srcAddr:dstAddr (72 bits)
                flowId[0] = ipv4Pkt.GetProtocol();
                memcpy(flowId+1, srcIp.GetRawHostAddress(), 4);
                memcpy(flowId+5, dstIp.GetRawHostAddress(), 4);
                flowIdSize = (8 + 32 + 32);
                pktIdSize = 0;
            }
            else if (ipv4Pkt.FlagIsSet(ProtoPktIPv4::FLAG_MF) ||
                     0 != ipv4Pkt.GetFragmentOffset())
            {
                // It's a fragment.
                // (make sure it doesn't have DF set!)
                if (ipv4Pkt.FlagIsSet(ProtoPktIPv4::FLAG_DF))
                {
                    // "Don't Fragment" flag set on a fragment? Invalid packet!
                    PLOG(PL_ERROR, "Smf::ProcessPacket() invalid packet: DF bit set on a fragment?\n");
                    return 0;
                }
                // flowId == protocol:srcAddr:dstAddr (72 bits)
                flowId[0] = ipv4Pkt.GetProtocol();
                memcpy(flowId+1, srcIp.GetRawHostAddress(), 4);
                memcpy(flowId+5, dstIp.GetRawHostAddress(), 4);
                flowIdSize = (8 + 32 + 32);
                // pktId == 32 bits of ID:df:mf:fragmentOffset
                memcpy(pktId, ipv4Pkt.GetIDPtr(), 4);
                pktIdSize = 32;
            }
            else
            {
                // Is this an IPSec packet?
                // (TBD) Do we need to search a chain of headers for IPv4 packets
                //       (I.e., implement a GetIPv4PktID() method as we did for IPv6?)
                switch (ipv4Pkt.GetProtocol())
                {
                    case ProtoPktIP::AUTH:
                    {
                        PLOG(PL_DETAIL, "Smf::ProcessPacket() processing IPv4 AUTH packet ...\n");
                        ProtoPktAUTH ah;
                        if (ah.InitFromBuffer(ipv4Pkt.AccessPayload(), ipv4Pkt.GetPayloadLength()))
                        {
                            // flowId == protocol:srcAddr:dstAddr:spi (104 bits)
                            flowId[0] = ipv4Pkt.GetProtocol();
                            memcpy(flowId+1, srcIp.GetRawHostAddress(), 4);
                            memcpy(flowId+5, dstIp.GetRawHostAddress(), 4);
                            memcpy(flowId+9, ah.GetSPIPtr(), 4);
                            flowIdSize = (8 + 32 + 32 + 32);
                            // pktIdPtr == 32 bits of IPSec AH sequence no.
                            memcpy(pktId, ah.GetSequencePtr(), 4);
                            pktIdSize = 32;
                            if (GetDebugLevel() > PL_DETAIL)
                            {
                                PLOG(PL_ALWAYS, "   AUTH pkt: src>%s ", srcIp.GetHostString());
                                PLOG(PL_ALWAYS, "dst>%s spi>%08x seq>%lu\n", dstIp.GetHostString(), ah.GetSPI(), ah.GetSequence());
                            }
                        }
                        else
                        {
                            PLOG(PL_WARN, "Smf::ProcessPacket() warning: ProtoPktIP::AUTH::InitFromBuffer() failed!\n");
                            return 0;
                        }
                        break;
                    }
                    case ProtoPktIP::ESP:
                    {
                        PLOG(PL_DETAIL, "Smf::ProcessPacket() processing IPv4 ESP packet ...\n");
                        ProtoPktESP esp;
                        if (esp.InitFromBuffer(ipv4Pkt.GetPayloadLength(), ipv4Pkt.AccessPayload(), ipv4Pkt.GetPayloadLength()))
                        {
                            // flowId == protocol:srcAddr:dstAddr:spi (104 bits)
                            flowId[0] = ipv4Pkt.GetProtocol();
                            memcpy(flowId+1, srcIp.GetRawHostAddress(), 4);
                            memcpy(flowId+5, dstIp.GetRawHostAddress(), 4);
                            memcpy(flowId+9, esp.GetSPIPtr(), 4);
                            flowIdSize = (8 + 32 + 32 + 32);
                            // pktIdPtr == 32 bits of IPSec ESP sequence no.
                            memcpy(pktId, esp.GetSequencePtr(), 4);
                            pktIdSize = 32;
                            if (GetDebugLevel() > PL_DETAIL)
                            {
                                PLOG(PL_ALWAYS, "   ESP pkt: src>%s ", srcIp.GetHostString());
                                PLOG(PL_ALWAYS, "dst>%s spi>%08x seq>%lu\n", dstIp.GetHostString(), esp.GetSPI(), esp.GetSequence());
                            }
                        }
                        else
                        {
                            PLOG(PL_WARN, "Smf::ProcessPacket() warning: ProtoPktIP::ESP::InitFromBuffer() failed!\n");
                            return 0;
                        }
                        break;
                    }
                    default:
                        // Fetch packet ID for DPD (optionally resequence)
                        if (srcIface.GetResequence())
                        {
                            // (TBD) The ip4_seq_mgr should use "protocol" as part of its "flowId"
                            UINT16 newPktId = ip4_seq_mgr.IncrementSequence(current_update_time, &dstIp, &srcIp);
                            ipv4Pkt.SetID(newPktId, true);
                        }
                        // flowId == protocol:srcAddr:dstAddr (72 bits)
                        flowId[0] = ipv4Pkt.GetProtocol();
                        memcpy(flowId+1, srcIp.GetRawHostAddress(), 4);
                        memcpy(flowId+5, dstIp.GetRawHostAddress(), 4);
                        flowIdSize = (8 + 32 + 32);
                        // pktIdPtr == 16 bits of IPv4 ID field
                        memcpy(pktId, ipv4Pkt.GetIDPtr(), 2);
                        pktIdSize = 16;
                        break;
                }  // end switch(ipv4Pkt.GetProtocol())
            }  // end if/else (isFragment)

            // If hashing is enabled, compute and append "pktId" with hashValue
            if (SmfHash::NONE != GetHashType())
            {
                // How much space in our pktId is left for a hash value
                unsigned int pktIdBytes = (pktIdSize >> 3);
                unsigned int sizeRemainder = pktIdSize & 0x07;
                if (0 != (sizeRemainder & 0x07))
                {
                    // Pad pktId with zeroes to next byte boundary
                    unsigned char mask = 0xff << (8 - sizeRemainder);
                    pktId[pktIdBytes] &= mask;
                    pktIdBytes++;
                }
                // Put hash value after pktId (if applicable)
                char* hashValuePtr = pktId + pktIdBytes;

                hash_algorithm->ComputeHashIPv4(ipv4Pkt);
                unsigned int hashBytes = hash_algorithm->GetLength();
                memcpy(hashValuePtr, hash_algorithm->GetValue(), hashBytes);
                pktIdBytes += hashBytes;
                pktIdSize = pktIdBytes << 3;  // convert to length in bits
            }  // end if (SmfHash::NONE != GetHashType())

            ttl = ipv4Pkt.GetTTL();
            if ((ttl > 1) && !is_tunnel && !outbound) ipv4Pkt.DecrementTTL();

            break;
        }  // end case(4)  (IPv4 packet)

        case 6:
        {
            // This section of code makes sure its a valid packet to forward
            // per Section 4.0 of draft-ietf-manet-smf-06
            ProtoPktIPv6 ipv6Pkt(ipPkt);
            ipv6Pkt.GetDstAddr(dstIp);
            if (!dstIp.IsMulticast() && !GetUnicastEnabled() && !outbound)      // only forward multicast dst unless unicast enabled
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping non-multicast IPv6 pkt\n");
                return 0;
            }
            else if (dstIp.IsLinkLocal() && !is_tunnel && !outbound)  // don't forward if link-local dst
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping link-local IPv6 pkt\n");
                return 0;
            }
            ipv6Pkt.GetSrcAddr(srcIp);
            if (!outbound && IsOwnAddress(srcIp))       // don't forward locally-generated packets
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping locally-generated IPv6 pkt\n");
                return 0;

            }
            else if (srcIp.IsLinkLocal() && !is_tunnel && !outbound)  // don't forward if link-local src
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping link-local sourced IPv6 pkt\n");
                return 0;
            }
            // (TBD) What about site local?

            DpdType dpdType;
            if (srcIface.GetResequence())
            {
                // Resequence or fetch dpdType, etc as appropriate
                dpdType = ResequenceIPv6(ipv6Pkt, flowId, &flowIdSize, pktId, &pktIdSize);
                // Update length of ProtoPktIP passed into this routine
                ipPkt.SetLength(ipv6Pkt.GetLength());
            }
            else
            {
                // Fetch the dpdType, etc
                dpdType = GetIPv6PktID(ipv6Pkt, flowId, &flowIdSize, pktId, &pktIdSize);
            }

            // At this point we have a valid dpdType
            if (SmfHash::NONE != GetHashType())
            {
                // We are either doing H-DPD or a hybrid
                if (idpd_enable)
                {
                    if (ihash_only)
                    {
                        // I-DPD + hash mode
                        ASSERT(DPD_SMF_H != dpdType);
                        if (DPD_NONE == dpdType)
                        {
                            // Can't do I-DPD for unmarked packets!
                            // (TBD) we could use hash to attempt DPD anyway??
                            PLOG(PL_ERROR, "Smf::ProcessPacket() received IPv6 pkt with no DPD identifier\n");
                            return 0;
                        }
                        // will append hash to current pktId
                    }
                    else
                    {
                        // I-DPD - hash_mode
                        // hash non-IPSec, non-FRAG
                        switch (dpdType)
                        {
                            case DPD_IPSEC:
                            case DPD_FRAG:
                                // append hash value to pktId
                                break;
                            case DPD_SMF_H:
                                // pktId already is hash value
                                break;
                            default:
                                // pure H-DPD, will use hash value for pktId
                                memcpy(flowId, ipv6Pkt.GetSrcAddrPtr(), 16);
                                flowIdSize = 128;
                                pktIdSize = 0;  // hash calc below will set this
                                break;
                        }
                    }  // end if/else (ihash_only)
                }
                else
                {
                    // pure H-DPD
                    if (DPD_SMF_H != dpdType)
                    {
                        memcpy(flowId, ipv6Pkt.GetSrcAddrPtr(), 16);
                        flowIdSize = 128;
                        pktIdSize = 0;  // hash calc below will set this
                    }
                }
                // We don't need to rehash when dpdType == DPD_SMF_H
                if (DPD_SMF_H != dpdType)
                {
                    // This section performs a hash of the packet for SMF H-DPD
                    // How much space in our pktId is left for a hash value
                    unsigned int pktIdBytes = (pktIdSize >> 3);
                    unsigned int sizeRemainder = pktIdSize & 0x07;
                    if (0 != (sizeRemainder & 0x07))
                    {
                        // Pad pktId with zeroes to next byte boundary
                        unsigned char mask = 0xff << (8 - sizeRemainder);
                        pktId[pktIdBytes] &= mask;
                        pktIdBytes++;
                    }
                    // Put hash value after pktId (if applicable)
                    char* hashValuePtr = pktId + pktIdBytes;
                    hash_algorithm->ComputeHashIPv6(ipv6Pkt);
                    unsigned int hashBytes = hash_algorithm->GetLength();
                    memcpy(hashValuePtr, hash_algorithm->GetValue(), hashBytes);
                    pktIdBytes += hashBytes;
                    pktIdSize = pktIdBytes << 3;
                }
            }
            else if (idpd_enable)
            {
                // pure I-DPD
                if (DPD_NONE == dpdType)
                {
                    // Can't do I-DPD for unmarked packets!
                    // (TBD) we could use hash to attempt DPD anyway??
                    PLOG(PL_ERROR, "Smf::ProcessPacket() received IPv6 pkt with no DPD identifier\n");
                    return 0;
                }
            }
            else
            {
                // no DPD at all (yikes!!)
                PLOG(PL_DETAIL, "Smf::ProcessPacket() warning: forwarding packet with no DPD\n");
            }
            ttl = ipv6Pkt.GetHopLimit();
            if ((ttl > 1) && !is_tunnel && !outbound)
                ipv6Pkt.SetHopLimit(ttl - 1);
            break;
        }  // end case IPv6

        default:
            PLOG(PL_ERROR, "Smf::ProcessPacket() unknown IP protocol version\n");
            return 0;
    }  // end switch (version)

    mrcv_count++;  // increment multicast received count
    srcIface.IncrementMcastCount();

#ifdef ADAPTIVE_ROUTING

        // If there is an AdaptiveRouting interface group, this will
        // be looked up (or created as needed for new flowS)
        MulticastFIB::Entry* fibEntry = NULL;
        MulticastFIB::UpstreamRelay* nextHop = NULL;
        if (version != 4)
        {
            PLOG(PL_ERROR, "Smf::ProcessPacket() Must be ipv4\n");
            return 0;
        }
        ProtoPktIPv4 ipv4Pkt(ipPkt);

        //ProtoPktUDP udpPkt;         // We dont know if its a UDP packet, and we shouldn't actually use this.
        SmartDataPkt smartPkt;      // If it was an ACK, we would have handled it already.  TODO: Change for asymmetric.
        unsigned int pktCount = 0;
        bool duplicate = false;
        bool broadcast;
        bool duplicateMark = false;

        // Only interested in ipV4 packets
        // Initialize a smartPacket from the payload of the ip packet.
        if (!isARAck)
        {
            PLOG(PL_DEBUG, "Smf::ProcessPacket(): successfully initialized data packet\n" );
            // Check to see if that packet is a SmartPacket...
            if(ipv4Pkt.GetTOS() >>2 >= SmartPkt::ADAPTIVE_DSCP_MIN && ipv4Pkt.GetTOS() >> 2 <= SmartPkt::ADAPTIVE_DSCP_MAX)
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): SmartPkt\n" );
                if (outbound)
                {
                    //PLOG(PL_DEBUG, "Smf::ProcessPacket(): Outbound Smart Pkt\n" );
                    //PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New UDP Length: Total: %d, Buffer: %d\n", udpPkt.GetLength(), udpPkt.GetBufferLength());
                    //PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New IP Length: Total: %d, Buffer: %d\n", ipPkt.GetLength(), ipPkt.GetBufferLength());
                    //PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New IPv4 Length: Total: %d, Buffer: %d\n", ipv4Pkt.GetLength(), ipv4Pkt.GetBufferLength());
                    //PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New Eth Length: Total: %d, Buffer: %d\n", ethPkt.GetLength(), ethPkt.GetBufferLength());

                    // If this is a new, outbound packet, it has not had the SmartDataPkt header inserted yet.
                    // Here we add it.
                    // check buffer size. Need to incresae the buffer if the buffer isn't big enough. TODO: This hasn't been tested.
                    // If ethernet buffer is too small
                    if (ethPkt.GetLength() + 16 > ethPkt.GetBufferLength())
                    {
                        PLOG(PL_DEBUG, "Smf::ProcessPacket(): Need more ethernet buffer space\n");
                        UINT32 newBuffer[ethPkt.GetLength()/4 + 4];
                        unsigned int oldLen = ethPkt.GetBufferLength();

                        UINT32* ipBuffer = newBuffer + 4; // 14 bytes plus 2

                        memcpy((char *)newBuffer, (char*) ethPkt.GetBuffer(),ethPkt.GetBufferLength());
                        unsigned int ethBufferLen = ethPkt.GetBufferLength();
                        unsigned int ipBufferLen = ipv4Pkt.GetBufferLength();
                        ProtoPktETH ethPkt((UINT32*)newBuffer,   ethBufferLen+ 16);
                        ProtoPktIPv4 ipv4Pkt(ipBuffer,ipBufferLen + 16);

                    }
                    // If IP buffer is too small
                    else if (ipv4Pkt.GetLength() + 16 > ipv4Pkt.GetBufferLength())
                    {
                        PLOG(PL_DEBUG, "Smf::ProcessPacket(): Need more ip buffer space\n");
                        unsigned int ipBufferLen = ipv4Pkt.GetBufferLength();
                        UINT32* ipBuffer = (UINT32*)ethPkt.AccessPayload(); // 14 bytes plus 2
                        if (!ipPkt.InitFromBuffer(ethPkt.GetPayloadLength()+16,ipBuffer,ethPkt.GetPayloadLength()+16))
                        {
                            PLOG(PL_ERROR, "Smf::ProcessPacket():IP Packet modification\n");
                        }

                        ProtoPktIPv4 ipv4Pkt(ipPkt);
                    }
                    // Now we assume the buffer is "big enough".

                    // shift payload to the right by 16 bytes (dont make this constant). to make room for header.
                    // Figure out how long the actual pacekt user data is.
                    unsigned int ipDataLength = ipv4Pkt.GetPayloadLength();
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): Get IP Length\n");
                    int headerLen = smartPkt.getHeaderLengthNoPath()*4;
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): adding %d bytes for the header\n", headerLen);
                    memmove((char*)ipv4Pkt.GetPayload()+headerLen, (char*)ipv4Pkt.GetPayload(),ipDataLength);
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): Complete memmove\n");
                    // update data lengths
                    ipv4Pkt.SetPayloadLength(ipDataLength+16);
                    ipPkt.SetLength(ipv4Pkt.GetLength());           // Since data length is stored as a local variable
                    ethPkt.SetPayloadLength(ipv4Pkt.GetLength());
                    // Initialize smart header.
                    if(!smartPkt.initIntoBuffer(ipv4Pkt.AccessPayload(),ipv4Pkt.GetPayloadLength()))
                    {
                        PLOG(PL_ERROR, "Smf::ProcessPacket(): Smart Packet Initialization Failed\n");
                    }
                    // Just leave room for header for now
                    // Set source address in the header.
                    smartPkt.setSrcIPAddr(srcIp);
                    ProtoAddress newAddr;
                    smartPkt.getSrcIPAddr(newAddr);
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): Finished Initialization\n");

                }
                else // If this is not an outbound packet, dont need to add header.
                {
                    // Initialize packet header information, which should exist!
                    smartPkt.initFromBuffer(ipv4Pkt.AccessPayload(),ipv4Pkt.GetPayloadLength());

                }
            }
            else
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): Bad Packet: Packet Details:\nUDP?: %d\n", (ProtoPktIP::UDP == ipv4Pkt.GetProtocol()));
            }

        }

        // To simplify the constant checking of SmartPkt Requirements.
        bool isSmartPkt =   (ipv4Pkt.GetTOS() >> 2 >= SmartPkt::ADAPTIVE_DSCP_MIN && ipv4Pkt.GetTOS() >> 2 <= SmartPkt::ADAPTIVE_DSCP_MAX) &&
                            (smartPkt.initFromBuffer(ipv4Pkt.AccessPayload(), ipv4Pkt.GetPayloadLength()));
        Interface::AssociateList::Iterator iterator(srcIface);
        Interface::Associate* assoc;

        // Check for a duplicate packet.
        // This is DPD stage 2, where we look at the addresses marked in the packet.
        while (!isARAck && isSmartPkt && !duplicateMark && (NULL != (assoc = iterator.GetNextItem())))
        {
            if (smartPkt.pathContains(assoc->GetInterface().GetIpAddress()))
            {
                duplicateMark= true;
                // This is a duplicate packet, Drop
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): duplicate copy! no ACK, no forward\n");
                return 0;
            }
        }

        if (isSmartPkt && !duplicateMark && !isARAck)
        {

            // Here we add a Mark to the packet for the current node.

            // In the event that the currently allocated buffer is not large enough to add an additional node...
            // We need to increase the buffer size.
            if (ethPkt.GetLength() + 4 > ethPkt.GetBufferLength())
                {
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): Need more buffer space\n");
                    UINT32 newBuffer[ethPkt.GetLength()/4 + 1];
                    unsigned int oldLen = ethPkt.GetBufferLength();

                    UINT32* ipBuffer = newBuffer + 4; // 14 bytes plus 2

                    memcpy((char *)newBuffer, (char*) ethPkt.GetBuffer(),ethPkt.GetBufferLength());
                    unsigned int ethBufferLen = ethPkt.GetBufferLength();
                    unsigned int ipBufferLen = ipv4Pkt.GetBufferLength();
                    ProtoPktETH ethPkt((UINT32*)newBuffer,   ethBufferLen+ 4);
                    ProtoPktIPv4 ipv4Pkt(ipBuffer,ipBufferLen + 4);
                    smartPkt.initFromBuffer(ipv4Pkt.AccessPayload(), ipv4Pkt.GetPayloadLength()+4);
                }
                else if (ipv4Pkt.GetLength() + 4 > ipv4Pkt.GetBufferLength())
                {
                    unsigned int ipBufferLen = ipv4Pkt.GetBufferLength();
                    UINT32* ipBuffer = (UINT32*)ethPkt.AccessPayload(); // 14 bytes plus 2
                    if (!ipPkt.InitFromBuffer(ethPkt.GetPayloadLength()+4,ipBuffer,ethPkt.GetPayloadLength()+4))
                    {
                        PLOG(PL_ERROR, "Smf::ProcessPacket():IP Packet modification\n");
                    }

                    ProtoPktIPv4 ipv4Pkt(ipPkt);

                    smartPkt.initFromBuffer(ipv4Pkt.AccessPayload(), ipv4Pkt.GetPayloadLength()+4);

                }
                // At this point, the buffer is large enough to support the adding of a path.

                PLOG(PL_DEBUG, "Smf::ProcessPacket(): marking... original IP length: %d\n", ipv4Pkt.GetPayloadLength());
                // Get a pointer to the user data.
                char* payloadPtr = (char*) smartPkt.getPayload();
                unsigned int dataLen = ipv4Pkt.GetPayloadLength() - (payloadPtr - (char*)ipv4Pkt.AccessPayload()); //convert word to bytes
                 // Shift the memory contents in the buffer to the right by 4 bytes (for an extra address) in the SmartPkt header.
                memmove(payloadPtr + 4, payloadPtr, dataLen);
                // Add the extra node to the path
                smartPkt.appendNodeToPath(srcIface.GetIpAddress());
                // Update packet lengths of all involved protocols.

                ipv4Pkt.SetPayloadLength(ipv4Pkt.GetPayloadLength()+4);
                ipPkt.SetLength(ipv4Pkt.GetLength());
                ethPkt.SetPayloadLength(ipv4Pkt.GetLength());

                PLOG(PL_DEBUG, "Smf::ProcessPacket(): checking received packet ... Q = %f\n", smartPkt.getQFactor());
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): checking received packet ... C = %f\n", smartPkt.getCFactor());
                int pathlength = smartPkt.getPathLength();
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): checking received packet ... Path length = %d\n", pathlength);
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): checking received packet ... Path: ");
                ProtoAddress tempAddr;
                if (GetDebugLevel() >= PL_DEBUG)
                {
                    for (int i = 0; i < pathlength; i++)
                    {
                        smartPkt.getPathNodeAt(i, tempAddr);
                        PLOG(PL_ALWAYS, "%s, ", tempAddr.GetHostString());

                    }
                    PLOG(PL_ALWAYS, "\n");
                }
                smartPkt.getSrcIPAddr(tempAddr);
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): checking received packet ... src IP = %s\n", tempAddr.GetHostString());
        }
        if (isARAck)
        {
            broadcast = true;
        }
        else
        {
            // Update fib entry
            bool updateController;
            // Parse Flow list code added to mcastFib
            // This will make sure flow table is updated, and find the relevant fibEntry.
            if(!mcast_fib.ParseFlowList(ipPkt,fibEntry,time_ticker.Update(), updateController, prevHopAddr))
            {
                PLOG(PL_ERROR, "Smf::ProcessPacket(): unable to parse flow list\n");
                return 0;
            }
            // Add the flow to the controller if we need to. This is set via the ParseFlowList function.
            if (updateController)
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): new flow, updating controller\n");
                smart_controller->AddFlow(fibEntry->GetFlowDescription());
            }
            // Now fib entry exists, we can ask for probability, and randomly decide whether to broadcast.
            nextHop = fibEntry->getDownstreamRelay();
            // Generate a random number
            double rand_num = ((double) rand() / (RAND_MAX));
            PLOG(PL_DEBUG, "Smf::ProcessPackeT(): flow table look up -> next hop = %s.\n", nextHop->GetAddress().GetHostString());
            PLOG(PL_DEBUG, "Smf::ProcessPackeT(): flow table look up -> P(unicast) = %f.\n", fibEntry->getUnicastProb());
            // Compute whether or not to broadcast, based on UnicastProbability of the fibEntry, and the generated random number
            broadcast = rand_num >= fibEntry->getUnicastProb();
            // debug.
            if (broadcast)
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): random decision: broadcast.\n");
            }
            else
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): random decision: unicast\n");
            }
        }

#endif // ADAPTIVE_ROUTING

#ifdef ELASTIC_MCAST
    // If there is an ElasticMcast interface group, this will
    // be looked up (or created as needed for new flows)
    MulticastFIB::Entry* fibEntry = NULL;
    bool recvNoted = false;
    MulticastFIB::TokenBucket* bucket = NULL;

#endif  // ELASTIC_MCAST

    // Iterate through potential outbound interfaces ("associate" interfaces)
    // for this "srcIface" and populate "dstIfArray" with indices of
    // interfaces through which the packet should be forwarded.
    bool asym = false;
    int dstCount = 0;
    bool ecdsBlock = false;
    bool forward = false;

#ifdef ADAPTIVE_ROUTING
    // If we're in ADAPTIVE_ROUTING, we've already defined the iterator.
    iterator.Reset();
#else
    Interface::AssociateList::Iterator iterator(srcIface);
    Interface::Associate* assoc;
#endif // ADAPTIVE_ROUTING

    // Loop through each interface.
    while (NULL != (assoc = iterator.GetNextItem()))
    {
        InterfaceGroup& ifaceGroup = assoc->GetInterfaceGroup();
        RelayType relayType = ifaceGroup.GetRelayType();
        Interface& dstIface = assoc->GetInterface();

#ifdef ELASTIC_MCAST
        // yyy - change to use IsElastic() method
        bool elastic = ifaceGroup.GetElasticMulticast() || dstIface.GetElasticMulticast();
        // Link-local multicast on a tunnel is forwarded with the relay
        // decision. Elastic flow control is for other multicast.
        // 224.0.0.55 is handled before this loop. Duplicate detection
        // below still applies.
        bool linkLocalControl = is_tunnel && dstIp.IsMulticast() && dstIp.IsLinkLocal();
        // Link-local traffic skips UpdateElasticRouting(), which is where
        // elastic groups apply DENY, so check policies here for it too.
        if ((!elastic || linkLocalControl) && mcast_controller->HasPolicies())
        {
            // Check for matching fibEntry to get "default forwarding status".  This is used to
            // check if there is a DENY policy for the given flow.  Note that currently, the ligher-weight
            // "exhaustiveSearch=false" match is used. TBD - use approach similar to what elastic multicast
            // code does to do "exhaustiveSearch=true" to find the true best match policy on newly detected
            // flows, but note then flow_table entries will need to be maintained for per-packet handling
            ProtoFlow::Description flowDescription;
            flowDescription.InitFromPkt(ipPkt);
            fibEntry = mcast_fib.FindBestMatch(flowDescription, false);
            if (MulticastFIB::DENY == fibEntry->GetDefaultForwardingStatus())
            {
                // If outbound, pass through (only to current interface), else ignore
                if (outbound)
                {
                    // This instructs the controller pass-through the
                    // outbound packet on the given interface.
                    dstIfArray[0] = srcIface.GetIndex();
                    return 1;
                }
                else
                {
                    return 0;
                }
            }
        }

        if (dstIface.IsManaged() && !dstIface.HasActiveMembership(dstIp))
        { // Host interfaces that don't have any active receivers should not be forwarded to
            continue;
        }
#else
        bool elastic = false;
#endif // if/else ELASTIC_MCAST

#ifdef  ADAPTIVE_ROUTING
        bool adaptive = ifaceGroup.GetAdaptiveRouting();
#else
        bool adaptive = false;
#endif  // end if/else ADAPTIVE_ROUTING

        // Should we forward this packet on this associated "dstIface"?
        bool ifaceForward = false;
        bool updateDupTree = false;
        switch (relayType)
        {
            case CF:
            {
                ifaceForward = relay_enabled;
                updateDupTree = ifaceForward;
                PLOG(PL_DETAIL, "Smf::ProcessPacket(): forward on interface?: %d  elastic?%i  relay-type:%i\n",
                     ifaceForward, elastic, relayType );
                break;
            }
            case E_CDS:
            {
 		        if (dstIp.IsMulticast())
                {
		            PLOG(PL_DETAIL, "Smf::ProcessPacket(): E_CDS relay_enable:%d relay_selected:%d\n", relay_enabled, relay_selected);
		            ifaceForward = (relay_enabled && relay_selected);
		        }
                else
                {
		            // Unicast DPD unique packets should be handled by the routing daemon
		            // regardless of the ECDS status. Compute the interface array
		            // as if the node was a relay, and return (unsigned int)-1 if the relay was disabled.
		            forward = true;
		            // Locally generated unicast packets should not be blocked by ECDS
		            // They are identified as they do not have a valid source MAC address.
		            if (prevHopAddr.IsValid())
		                ecdsBlock = !(relay_enabled && relay_selected);
		        }
		        updateDupTree = ifaceForward;
                break;
            }
            case S_MPR:
            {
                bool isSelector = IsSelector(prevHopAddr);
#ifdef ELASTIC_MCAST
                elastic &= isSelector;
#endif // ELASTIC_MCAST
#ifdef ADAPTIVE_ROUTING
                adaptive &= isSelector;
#endif
                ifaceForward = relay_enabled && isSelector;
                if (IsNeighbor(prevHopAddr))
                {
                    updateDupTree = true;
                }
                else if (ifaceForward)
                {
                    PLOG(PL_ERROR,"nrlsmf: received packet from asymmetric neighbor while in s-mpr mode, but neighbor was selector?!\n");
                    asym = true;
                    updateDupTree = true;
                }
                else
                {
                    PLOG(PL_DEBUG,"nrlsmf: received packet from asymmetric neighbor while in s-mpr mode, not marking duplicate table\n");
                    asym = true;
                    updateDupTree = false;
                }
                break;
            }
            // none of these below cases should occur
            case MPR_CDS:
            case NS_MPR:
                // (TBD) implement these
            default:
                ASSERT(0);
                break;
        }  // end switch (relayType)

        if (asym)
        {
            asym_count++;
            srcIface.IncrementAsymCount();
        }

        // If we have VRFs, check if the outgoing interface belongs to the
        // same VRF, if it doesn't, stop processing
        if (NULL != vrf)
        {
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): SRC VRF=\"%s\"\n", vrf->GetName());
            if (!vrf->IsMemberInterface(dstIface.GetIndex()))
            {
                // Check for a route leaking policy that will allow this packet to be forwarded to a different VRF
                bool leak = false;
                SmfVRF* dstvrf = vrf_list.GetVRFbyIfaceIndex(dstIface.GetIndex());
                if (NULL != dstvrf)
                {
                    PLOG(PL_DETAIL, "Smf::ProcessPacket(): DST VRF=\"%s\"\n", dstvrf->GetName());
                    SmfVRFPolicy* pol = vrf_policies.FindPolicy(vrf->GetName(), dstvrf->GetName());
                    PLOG(PL_DETAIL, "Found Policy? %u\n", pol?1:0);
                    if (NULL != pol && // Found a policy
                        // Is an allow list that contains the group, so leak it
                        ((pol->IsAllowed() && pol->containsGroup(dstIp)) ||
                        // Or is a deny list that does not contain the group, so leak it
                         (pol->IsDenied() && !pol->containsGroup(dstIp))))
                    {
                        leak = true;
                    }
                }
                //PLOG(PL_DETAIL, "Smf::ProcessPacket(): Interface %u does't belong to VRF %s\n", dstIface.GetIndex(), vrf->GetName());
                if (!leak) {
                    PLOG(PL_DETAIL, "Smf::ProcessPacket(): No VRF leak policy, Not forwarding packet to %d\n",dstIface.GetIndex());
                    continue;
                }
                PLOG(PL_MAX, "Smf::ProcessPacket(): VRF route leaking policy matched\n");
            }
        }

#ifdef ADAPTIVE_ROUTING
        smart_controller->UpdateInterfaces(dstIface.GetInterfaceAddress(),dstIface.GetIndex());
#endif // ADAPTIVE_ROUTING

        if (GetDebugLevel() >= PL_DETAIL)
        {
            char flowIdText[2048];
            char* ptr = flowIdText;
            unsigned int flowIdBytes = flowIdSize >> 3;
            if (flowIdBytes > 1027) flowIdBytes = 1027;
            int slen = 0;
            for (unsigned int i = 0; i < flowIdBytes; i++)
            {
                slen += snprintf(ptr, 2048 - slen, "%02x", (unsigned char)flowId[i]);
                ptr += 2;
            }
            char pktIdText[2048];
            ptr = pktIdText;
            unsigned int pktIdBytes = pktIdSize >> 3;
            if (pktIdBytes > 1027) pktIdBytes = 1027;
            for (unsigned int i = 0; i < pktIdBytes; i++)
            {
                slen += snprintf(ptr, 2048 - slen, "%02x", (unsigned char)pktId[i]);
                ptr += 2;
            }
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): evaluating packet for forwarding: forward>%d flowIdSize>%u flowId>%s pktIdSize>%u pktId>%s\n",
                         ifaceForward, flowIdSize, flowIdText, pktIdSize, pktIdText);
        }
        // For Elastic Multicast, we always need to do the duplicate check
        //PLOG(PL_DEBUG, "Smf::ProcessPacket(): Duplicate Packet Detection:  \n");
        bool sameIface = (&dstIface == &srcIface);
        if (ifaceForward || elastic || adaptive || (updateDupTree && sameIface))
        {
            if (dstIface.IsDuplicatePkt(current_update_time, flowId, flowIdSize, pktId, pktIdSize))
            {
                PLOG(PL_DETAIL, "Smf::ProcessPacket(): received duplicate IPv%d packet ...\n", version);
                dups_count++;
                dstIface.IncrementDuplicateCount();
#ifdef ELASTIC_MCAST
                elastic = false;  // ElasticMulticast only pays attention to non-duplicates
#endif // ELASTIC_MCAST
                ifaceForward = false;
                if ((NULL != recvDup) && (&dstIface == &srcIface))
                    *recvDup = true;
#ifdef ADAPTIVE_ROUTING
                // If duplicate packet detection phase 1 in SRR finds a duplicate...
                duplicate = true;   // Smart Routing pays attention to both duplicates and non-duplicates, but will not forward duplicates.
                if (isARAck)
                {
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): duplicate ACK!! dropping...\n");
                    return 0;
                }
                if (duplicateMark)
                {
                    // We do not ack or forward if we fail both DPD's
                    adaptive = false; // This shouldn't even be ack'd, SmartRouting can ignore this.
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): duplicate packet!! \n");
                }
#endif // ADAPTIVE_ROUTING
            }
#ifdef ELASTIC_MCAST
            else
            {
                nonDuplicate = true; // not a duplicate on at least one interface, so might NACK it
            }
#endif // ELASTIC_MCAST
            if (sameIface) srcIfaceMarked = true;
        }

	    if (!outbound && prevHopAddr.IsValid() && IsOwnAddress(prevHopAddr)) // don't forward locally-generated packets captured
	    {
#ifdef ADAPTIVE_ROUTING
                int temp = 0;
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): local packet, noop.\n");
#else
                PLOG(PL_DETAIL, "Smf::ProcessPacket() skipping locally-generated IP pkt\n");
                return 0;
#endif // ADAPTIVE_ROUTING
	    }

#ifdef ADAPTIVE_ROUTING
        // Process ACK here (after duplicate packet detection)
        if (isARAck && IsOwnAddress(dstIp))
        {
            ProtoPktUDP udpPkt;
            udpPkt.InitFromPacket(ipv4Pkt);
            SmartAck smartAck(udpPkt.AccessPayload(), udpPkt.GetBufferLength());
            PLOG(PL_DEBUG, "Smf::ProcessPacket():  ACK for me, handling\n" );
            // TODO: Is it for me? If not we need to forward it.
            // Send ack to controller for processing.
            smart_controller->HandleAck(smartAck, srcIface.GetIndex(), prevHopAddr, srcIface.GetInterfaceAddress(), (UINT16)ipv4Pkt.GetID());
            return -1;
        }

        // Mark forward bool based on broadcast and DPD result
        if (adaptive && isSmartPkt && !IsOwnAddress(dstIp) && !duplicate)
        {
            PLOG(PL_DEBUG, "Smf::ProcessPacket(): adaptive routing processing \n ");
            if (broadcast)
            {
                ifaceForward = true;
            }
            else
            {
                //PLOG(PL_DEBUG, "Smf::ProcessPacket(): unicast processing: next hop interface = %d, this interface = %d \n ", nextHop->GetInterfaceIndex(),dstIface.GetIndex());
                if (nextHop->GetInterfaceIndex() == dstIface.GetIndex())
                {
                    ifaceForward =  true;
                }
                else
                {
                    ifaceForward = false;
                }
            }
        }
        else
        {
            PLOG(PL_DEBUG, "local packet, do not forward \n ");
            ifaceForward = false;
        }
#endif // ADAPTIVE_ROUTING

#ifdef ELASTIC_MCAST
        bucket = NULL;
        if (!dstIp.IsMulticast() && IsOwnAddress(dstIp))
        {
            // Don't forward unicast packets destined to self
            ifaceForward = false;
        }
        if (elastic && !linkLocalControl)  // elastic is true only for non-duplicates
        {
            if (NULL == fibEntry)
            {
                ProtoFlow::Description flowDescription;
                flowDescription.InitFromPkt(ipPkt);
                fibEntry = UpdateElasticRouting(currentTick, flowDescription, srcIface, prevHopAddr, upstreamHistory, outbound, -1.0, (int)ttl);
                if (NULL == fibEntry)
                {
                    PLOG(PL_ERROR, "Smf::ProcessPacket() error: multicast FIB update failure!\n");
                    return 0;
                }
                // Cache the ttl for potential advertisement
                if (!fibEntry->IsManaged()) fibEntry->SetTTL(ttl);  // 'managed' flows have preset ttl
                if (MulticastFIB::DENY == fibEntry->GetDefaultForwardingStatus())
                {
                    // If outbound, pass through (only to current interface), else ignore
                    if (outbound)
                    {
                        // This instructs the controller to pass-through the
                        // outbound packet on the given interface.
                        dstIfArray[0] = srcIface.GetIndex();
                        return 1;
                    }
                    else
                    {
                        return 0;
                    }
                }
            }  // end if (NULL == fibEntry)
            if (!recvNoted && dstIp.IsMulticast() &&
                !dstIp.HostIsEqual(ElasticAck::ELASTIC_ADDR))
            {
                fibEntry->NoteRecv(currentTick);
                recvNoted = true;
            }
            // Get (or create if needed) the token bucket for this outbound iface
            bucket = fibEntry->GetBucket(dstIface.GetIndex());
            if (NULL != bucket)
            {
                // Check if the flow passes the bucket's rate limit test
                // according to its current forwarding status
                if (ifaceForward)
                {
                    ifaceForward = bucket->ProcessPacket(currentTick);
                }
            }
            else
            {
                PLOG(PL_ERROR, "Smf::ProcessPacket() error: new MulticastFIB::TokenBucket error: %s\n", GetErrorString());
                ifaceForward = false;  // for safety? TBD - or should we forward by default on error???
            }
        }  // end if (elastic)
#endif  // ELASTIC_MCAST

        // Do not send a received packet back out the tunnel it arrived on
        // when that would loop. Point-to-point has only one peer. A layered
        // interface, including mGRE, already distributes the packet.
        // Unlayered mGRE still forwards, and the GRE send omits the sender.
        if (ifaceForward && !outbound &&
            (dstIface.GetIndex() == srcIface.GetIndex()) &&
            (srcIface.IsLayered() || srcIface.IsP2PGre()))
        {
            ifaceForward = false;
        }
        // If we forward on this interface...
        if (ifaceForward)
        {
            if (((ttl > 1) || is_tunnel || outbound) && ((unsigned int)dstCount < dstIfArraySize))
            {
                dstIfArray[dstCount++] = dstIface.GetIndex();
#ifdef ELASTIC_MCAST
                if (NULL != bucket)
                    bucket->NoteSent(currentTick);
#endif // ELASTIC_MCAST
            }
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): Preparing to forward! DstCount = %d \n", dstCount );
        }
        // If we forward on any interface, then set the global forward boolean.
        forward = forward | ifaceForward;
    }  // end while (NULL != (assoc = iterator.GetNextItem()))

#ifdef ADAPTIVE_ROUTING
    // Planning to send an ACK
    if (isARAck)
    {
        if (forward)
        {
            ProtoAddress broadcastMAC;  // use broadcast ETH address for now
            broadcastMAC.ResolveEthFromString("ff:ff:ff:ff:ff:ff"); // Set the mac address to the broadcast mac.
            ethPkt.SetDstAddr(broadcastMAC);
            ethPkt.SetPayloadLength(ipPkt.GetLength());
        }
        else
        {
            return 0;
        }
        //}
//        else // If we're going to unicast the packet.
//        {
//            // Find host address:
//            ProtoAddress nextIp, currentIp = srcIface.GetIpAddress();
//            if (!smartAck.getNextAddress(currentIp,nextIp))
//            {
//                return 0;
//            }
//
//            ethPkt.SetDstAddr(nextHop->GetAddress()); // use the unicast MAC address
//            // Update metrics.
//            smart_controller->ProcessUnicastPacket(fibEntry->GetFlowDescription(),nextHop, (UINT16)ipv4Pkt.GetID(), (UINT16)ipv4Pkt.GetFragmentOffset());
//            ethPkt.SetPayloadLength(ipPkt.GetLength());
//        }
    }
    else if (isSmartPkt)
    {
        if (!outbound && true) // Only send ACK's if you received this packet.  If you're sending the initial packet, we dont need to ack.
        {


            // Grab some buffer space
            UINT32 ackBuffer[1400/4];
            ProtoAddress dstIpAddr;
            // Figure out to whom to send the ack.
            smartPkt.getSrcIPAddr(dstIpAddr);
            // Let the controller Build the ACK, since it has all the information.
            ProtoAddress  dstMac(prevHopAddr);
            smart_controller->UpdateNeighbors(srcIface.GetInterfaceAddress(), prevHopAddr);
            unsigned int ackLength = smart_controller->BuildAck(ackBuffer,                                      //buffer
                                                                1400,                                           // buffer length
                                                                dstMac,                                         // dst mac
                                                                srcIface.GetInterfaceAddress(),                 // src mac
                                                                dstIpAddr,                                      // ip of node for whom the ack is destined
                                                                srcIface.GetIpAddress(),                        // ip of node who is sending the ack
                                                                prevHopAddr,                                    // mac of who sent original packet
                                                                srcIface.GetInterfaceAddress(),                 // mac of who received original packet
                                                                fibEntry->GetFlowDescription(),                 // flow description
                                                                (UINT16)ipv4Pkt.GetID(),                        // sequence number
                                                                (UINT32)ipv4Pkt.GetFragmentOffset(),
                                                                IsOwnAddress(dstIp),
                                                                smartPkt.flagIsSet(SmartPkt::FLAG_BCAST));
            PLOG(PL_DEBUG, "Smf::ProcessPacket(): Ack Built \n ");
            if (0 != ackLength)
            {

                if (GetDebugLevel() >= PL_DEBUG)
                {
                    PLOG(PL_DEBUG, "Smf::ProcessPacket(): sending Smart ACK for flow \"");
                    fibEntry->GetFlowDescription().Print();  // to debug output or log
                    PLOG(PL_ALWAYS, " to mac address %s\n", dstMac.GetHostString());
                    PLOG(PL_DEBUG, "   source IP = %s\n", srcIface.GetIpAddress().GetHostString());
                    PLOG(PL_DEBUG, "   destination IP= %s.\n" , dstIpAddr.GetHostString());
                }
                // Send the ack.
                // If its a unicast, or if its a broadcast, need to send differently.
                if (smart_controller->AsymmetricMode)
                {
                    if (smartPkt.flagIsSet(SmartPkt::FLAG_BCAST)) // forward broadcast acknowledgement
                    {
                        // broadcast packet
                        unsigned int ackDstIfIndices[dstIfArraySize];
                        unsigned int numInterfaces = GetInterfaceList(srcIface,ackDstIfIndices,dstIfArraySize);
                        PLOG(PL_DEBUG, "   number of interfaces: %d\n", numInterfaces);
                        for (int i = 0; i < numInterfaces; i++)
                        {

                            PLOG(PL_DEBUG, "   sending via interface %d: ID: %d, Addr: %s\n", i+1, ackDstIfIndices[i], GetInterface(ackDstIfIndices[i])->GetInterfaceAddress().GetHostString());
                            output_mechanism->SendFrame(ackDstIfIndices[i], ((char*)ackBuffer) + 2, ackLength);
                        }

                    }
                    else // forward unicast acknowlegement
                    {

                        PLOG(PL_DEBUG, "   unicast forwarding \n" , dstIpAddr.GetHostString());
                        MulticastFIB::UpstreamRelayList relay_list = smart_controller->accessDownstreamRelayList();
                        PLOG(PL_DEBUG, "   retrieved Downsream interface list .\n" , dstIpAddr.GetHostString());

                        MulticastFIB::UpstreamRelay * nextHopRelay_ptr = (MulticastFIB::UpstreamRelay *)relay_list.FindUpstreamRelay(dstMac);
                        if (NULL != nextHopRelay_ptr)
                        {
                            PLOG(PL_DEBUG, "   relay found\n");
                            output_mechanism->SendFrame(nextHopRelay_ptr->GetInterfaceIndex(), ((char*)ackBuffer) + 2, ackLength);
                        }
                        else
                        {
                            PLOG(PL_ERROR, "   no relay with MAC address %s ... broadcasting\n" , dstMac.GetHostString());
                            unsigned int ackDstIfIndices[dstIfArraySize];
                            unsigned int numInterfaces = GetInterfaceList(srcIface,ackDstIfIndices,dstIfArraySize);
                            PLOG(PL_DEBUG, "   number of interfaces: %d\n", numInterfaces);
                            for (int i = 0; i < numInterfaces; i++)
                            {

                                PLOG(PL_DEBUG, "   sending over Interface %d: ID: %d, Addr: %s\n", i+1, ackDstIfIndices[i], GetInterface(ackDstIfIndices[i])->GetInterfaceAddress().GetHostString());
                                output_mechanism->SendFrame(ackDstIfIndices[i], ((char*)ackBuffer) + 2, ackLength);
                            }
                        }

                    }
                }
                else{
                    output_mechanism->SendFrame(srcIface.GetIndex(), ((char*)ackBuffer) + 2, ackLength);
                }
            }
            // The actual packet needs to be marked with the current IP address.
            smartPkt.setSrcIPAddr(srcIface.GetIpAddress()); // Set IP address so destination knows who to ack. This should NOT change size of packet.
            // If this is an outbound packet, this has already been done when the header was created.
        }
        else
        {
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): Outbound packet: no ACK needed \n ");
        }
        // If we  need to forward the packet: (This isn't the destination && this wasn't a duplicate)
        if (forward)
        {
            // If we're going to broadcast the packet:
            if (broadcast)
            {
                //PLOG(PL_DEBUG, "Smf::ProcessPacket(): Sending Broadcast \n ");
                // eth packet needs to be addressed to broadcast eth address. I *think* this happens, but just to be sure.
                smartPkt.setFlag(SmartPkt::FLAG_BCAST);
                ProtoAddress broadcastMAC;  // use broadcast ETH address for now
                broadcastMAC.ResolveEthFromString("ff:ff:ff:ff:ff:ff"); // Set the mac address to the broadcast mac.
                ethPkt.SetDstAddr(broadcastMAC);
                // Update metrics
                smart_controller->ProcessBroadcastPacket(fibEntry->GetFlowDescription(),(UINT16) ipv4Pkt.GetID(), (UINT16)ipv4Pkt.GetFragmentOffset());
                ethPkt.SetPayloadLength(ipPkt.GetLength());
            }
            else // If we're going to unicast the packet.
            {
                if (smart_controller->AsymmetricMode && smart_controller->checkForAdvertisement(fibEntry->GetFlowDescription(),nextHop->GetAddress()))
                {
                    UINT32 adBuffer[1400/4];
                    ProtoAddress broadcastIP;
                    broadcastIP.ResolveFromString("255.255.255.255");
                    unsigned int adLength = smart_controller->BuildPathAd(adBuffer,1400,nextHop->GetAddress(),srcIface.GetInterfaceAddress(),broadcastIP,srcIface.GetIpAddress() );
                    if (0 < adLength)
                    {
                        output_mechanism->SendFrame(dstIfArray[0], ((char*)adBuffer) + 2, adLength); // Send over the one interface we're going to unicast over.
                    }
                }
                smartPkt.resetFlag(SmartPkt::FLAG_BCAST);
                //PLOG(PL_DEBUG, "Smf::ProcessPacket(): Sending Unicast \n ");
                ethPkt.SetDstAddr(nextHop->GetAddress()); // use the unicast MAC address
                // Update metrics.
                smart_controller->ProcessUnicastPacket(fibEntry->GetFlowDescription(),nextHop, (UINT16)ipv4Pkt.GetID(), (UINT16)ipv4Pkt.GetFragmentOffset());
                ethPkt.SetPayloadLength(ipPkt.GetLength());
            }
            if (GetDebugLevel() >= PL_DEBUG)
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): sending Smart Packet for flow \"");
                fibEntry->GetFlowDescription().Print();  // to debug output or log
                PLOG(PL_ALWAYS, " to mac dest: %s\n", nextHop->GetAddress().GetHostString());
            }
        }
        else
        {
            PLOG(PL_DEBUG, "Smf::ProcessPacket(): No Forward \n ");
             if (IsOwnAddress(dstIp))
             {
                // Here we need to strip out the R2DN header before the packet goes upstreawm.
                // Packet length = 16 bytes + 4 * (length of path). This might change...
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): Removing SRR header \n ");
                // Get a pointer to the original UDP data
                char* ipDataPtr = (char*)smartPkt.getPayload();
                // Get a pointer to the start of the smartPkt.
                char* pktPtr = (char*) ipv4Pkt.GetPayload();
                // Figure out how long the data is
                unsigned int dataLen = ipv4Pkt.GetPayloadLength() - (ipDataPtr - (char*)ipv4Pkt.AccessPayload()); //convert word to bytes
                 PLOG(PL_DEBUG, "Smf::ProcessPacket(): Data Length: %d \n ", dataLen);
                 PLOG(PL_DEBUG, "Smf::ProcessPacket(): Header Length: %d \n ", ipDataPtr - pktPtr);
                 // Shift the memory contents in the buffer to the right by 4 bytes (for an extra address) in the SmartPkt header.
                memmove(pktPtr, ipDataPtr, dataLen);
                // Update packet lengths of all involved protocols.
                ipv4Pkt.SetPayloadLength(dataLen);
                ipPkt.SetLength(ipv4Pkt.GetLength());
                ethPkt.SetPayloadLength(ipv4Pkt.GetLength());

                if (duplicate || duplicateMark)
                    dstCount = 0;
            }
        }
        if (GetDebugLevel() >= PL_DEBUG)
            smart_controller->PrintRLMetrics();
    }

#endif // ADAPTIVE_ROUTING


    if ((dstCount > 0) && ((ttl <= 1) && !outbound && !is_tunnel))
    {
        PLOG(PL_DEBUG, "Smf::ProcessPacket(): received ttl-expired packet (ttl = %d)...\n", ttl);
        dstCount = 0;
    }
    if (dstCount > 0)
    {
        if (!outbound)
        {
            PLOG(PL_DETAIL, "Smf::ProcessPacket(): Preparing to forward! \n");
            srcIface.IncrementForwardCount();
            fwd_count++;
        }
    }

    if ((dstCount > 0) && ecdsBlock)
    {
        PLOG(PL_DEBUG, "Smf::ProcessPacket(): ECDS Block \n" );
	    // This node is not a selected ECDS relay
	    // Treat unicast packets specially
	    dstCount = -1;
    }

#ifdef ELASTIC_MCAST
    if (srcIface.IsReliable() && (nackCount > 0))
    {
        // A packet is 'nackable' if forwarded or nonDuplicate for flow of active interest
        bool nackable = (dstCount > 0) || (nonDuplicate && (NULL != fibEntry) && fibEntry->GetAckingStatus());
        if (nackable)
        {
            SendNack(srcIface, *upstreamHistory, upstreamSeq, nackCount);
            if (GetDebugLevel() >= PL_DEBUG)
            {
                PLOG(PL_DEBUG, "Smf::ProcessPacket(): sent NACK in response to data packet from %s for flow: ", upstreamHistory->GetAddress().GetHostString());
                // fibEntry is NULL when no elastic or policy lookup ran
                // (e.g. link-local multicast on a tunnel).
                if (NULL != fibEntry)
                    fibEntry->GetFlowDescription().Print();
                PLOG(PL_ALWAYS, "\n");
            }
        }
    }
#endif // ELASTIC_MCAST

    // If we are "resequencing" packets recv'd on this srcIface (smf rpush|rmerge)
    // we need to mark the DPD table so we don't end up potentially sending the
    // resequenced version of the packet back out this srcIface on which it
    // arrived (due to hearing a MANET neighbor forwarding this packet)
    // Also is srcIface is "layered", we mark the packet in its DPD table since
    // we don't re-forward "seen" packets on "layered" interfaces that have their
    // own independent multicast distribution mechanism.
    // Note this code was moved to here from above so that ElasticMulticast DENY
    // policy could avoid this code keeping unnecessary state
    if (!srcIfaceMarked)
    {
        if (srcIface.GetResequence() || (!outbound && srcIface.IsLayered()))
        {
            srcIface.IsDuplicatePkt(current_update_time, flowId, flowIdSize, pktId, pktIdSize);
        }
    }

#ifdef ADAPTIVE_ROUTING
    PLOG(PL_DEBUG, "Smf::ProcessPacket(): Return Value: %d\n",dstCount);
    PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New IP Length: Total: %d\n", ipPkt.GetLength());
    PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New IPv4 Length: Total: %d, Payload: %d\n", ipv4Pkt.GetLength(), ipv4Pkt.GetPayloadLength());
    PLOG(PL_DEBUG, "Smf::ProcessPacket(): After Mark: New Eth Length: Total: %d, Payload: %d\n", ethPkt.GetLength(), ethPkt.GetPayloadLength());
#endif // ADAPTIVE_ROUTING
    PLOG(PL_DETAIL, "Smf::ProcessPacket(): completed: forwarding on %d interfaces.\n", dstCount);
    return dstCount;
}  // end Smf::ProcessPacket()


#ifdef ELASTIC_MCAST

// True if addr is assigned to any interface on this host, including
// interfaces nrlsmf does not manage (such as a GRE underlay).
static bool IsHostAddress(const ProtoAddress& addr)
{
#ifndef WIN32
    struct ifaddrs* ifap = NULL;
    if (0 != getifaddrs(&ifap))
        return false;
    bool found = false;
    for (struct ifaddrs* ifa = ifap; (NULL != ifa) && !found; ifa = ifa->ifa_next)
    {
        if (NULL == ifa->ifa_addr)
            continue;
        ProtoAddress local;
        if ((AF_INET == ifa->ifa_addr->sa_family) && (ProtoAddress::IPv4 == addr.GetType()))
            local.SetRawHostAddress(ProtoAddress::IPv4,
                (const char*)&((struct sockaddr_in*)ifa->ifa_addr)->sin_addr, 4);
        else if ((AF_INET6 == ifa->ifa_addr->sa_family) && (ProtoAddress::IPv6 == addr.GetType()))
            local.SetRawHostAddress(ProtoAddress::IPv6,
                (const char*)&((struct sockaddr_in6*)ifa->ifa_addr)->sin6_addr, 16);
        else
            continue;
        found = local.HostIsEqual(addr);
    }
    freeifaddrs(ifap);
    return found;
#else
    return false;
#endif // !WIN32
}

bool Smf::AckNamesThisHost(const ElasticAck& ack, Interface& ackIface)
{
    UINT8 count = ack.GetUpstreamListLength();
    if (0 == count)
        return RelaysFlowOnto(ack, ackIface);
    ProtoAddress upstreamAddr;
    for (UINT8 i = 0; i < count; i++)
    {
        if (!ack.GetUpstreamAddr(i, upstreamAddr))
            continue;
        if (ProtoAddress::ETH == upstreamAddr.GetType())
            continue;
        if (upstreamAddr.HostIsEqual(PROTO_ADDR_ANY) ||
            upstreamAddr.HostIsEqual(PROTO_ADDR_ANY6))
            return RelaysFlowOnto(ack, ackIface);
        if (IsOwnAddress(upstreamAddr) || IsHostAddress(upstreamAddr))
            return true;
    }
    return false;
}  // end Smf::AckNamesThisHost()

bool Smf::RelaysFlowOnto(const ElasticAck& ack, Interface& iface)
{
    // An EM_ACK that names no relay reaches every neighbor on a GRE
    // tunnel. Only a node that forwards the flow onto that tunnel can be
    // its relay there. A node that receives the flow from this same tunnel is
    // downstream like the sender, and applying the EM_ACK would make it
    // claim downstream members it does not have.
    ProtoAddress dstIp, srcIp;
    if (!ack.GetDstAddr(dstIp) || !ack.GetSrcAddr(srcIp))
        return false;
    ProtoFlow::Description flowDescription(dstIp, srcIp, ack.GetTrafficClass(), ack.GetProtocol());
    MulticastFIB::Entry* entry = mcast_fib.FindEntry(flowDescription);
    if (NULL == entry)
        return false;
    // A relay sends the flow onto iface (it has an outbound bucket there)
    // and receives it on some other interface. A node with any upstream
    // relay on iface receives the flow from this tunnel. With no upstream
    // relay recorded yet (the flow was just detected), it is not known
    // to be a relay: the EM_ACK repeats, so a later one applies.
    if (NULL == entry->AccessBucketList().FindBucket(iface.GetIndex()))
        return false;
    bool otherIface = false;
    MulticastFIB::UpstreamRelayList::Iterator uperator(entry->AccessUpstreamRelayList());
    MulticastFIB::UpstreamRelay* relay;
    while (NULL != (relay = uperator.GetNextItem()))
    {
        if (relay->GetInterfaceIndex() == iface.GetIndex())
            return false;
        otherIface = true;
    }
    return otherIface;
}  // end Smf::RelaysFlowOnto()
#endif // ELASTIC_MCAST

void Smf::FilterAckedTunnelPeers(unsigned int ifaceIndex, ProtoPktIP& ipPkt, ProtoAddressList& dests)
{
#ifdef ELASTIC_MCAST
    // EM_ACKs hold a flow at FORWARD for a whole interface. On a tunnel
    // with several unicast peers each peer gets its own copy, so only the
    // peers that acknowledged the flow need the full rate. A multicast
    // underlay remote reaches every peer at once, so it is left alone.
    if (NULL == mcast_controller)
        return;
    ProtoAddress dstIp;
    if (!ipPkt.GetDstAddr(dstIp) || !dstIp.IsMulticast() || dstIp.IsLinkLocal() ||
        dstIp.HostIsEqual(ElasticAck::ELASTIC_ADDR))
        return;
    ProtoAddressList::Iterator dit(dests);
    ProtoAddress dest;
    while (dit.GetNextAddress(dest))
    {
        if (!dest.IsUnicast())
            return;
    }
    ProtoFlow::Description flowDescription;
    flowDescription.InitFromPkt(ipPkt);
    MulticastFIB::Entry* entry = mcast_fib.FindEntry(flowDescription);
    if ((NULL == entry) || (MulticastFIB::FORWARD == entry->GetDefaultForwardingStatus()))
        return;  // unknown flow, or forwarded by policy
    MulticastFIB::TokenBucket* bucket = entry->AccessBucketList().FindBucket(ifaceIndex);
    if ((NULL == bucket) || (MulticastFIB::FORWARD != bucket->GetForwardingStatus()))
        return;
    ProtoFlow::Description membershipDescription;
    membershipDescription.InitFromPkt(ipPkt, ifaceIndex);
    MulticastFIB::Membership* membership =
        mcast_controller->AccessMembershipTable().FindMembership(membershipDescription);
    // Static or IGMP membership on the tunnel: every peer gets the flow.
    if ((NULL == membership) || !membership->FlagIsSet(MulticastFIB::Membership::ELASTIC) ||
        membership->FlagIsSet(MulticastFIB::Membership::STATIC) ||
        membership->FlagIsSet(MulticastFIB::Membership::MANAGED))
        return;
    ProtoAddressList acked;
    MulticastFIB::DownstreamRelayList::Iterator rit(membership->AccessDownstreamRelayList());
    MulticastFIB::DownstreamRelay* relay;
    while (NULL != (relay = rit.GetNextItem()))
    {
        // An acknowledging peer that matches no destination (its previous
        // hop was not learned as its underlay address) could be any peer:
        // keep every peer rather than starve it.
        const ProtoAddress& prevHop = relay->GetMacAddr();
        if (!prevHop.IsValid() || !dests.Contains(prevHop))
            return;
        if (!acked.Contains(prevHop))
            acked.Insert(prevHop);
    }
    if (acked.IsEmpty())
        return;
    if (bucket->ProcessUnackedPeers(time_ticker.Update()))
        return;  // the others still get the limited rate
    dests.Destroy();
    ProtoAddressList::Iterator ait(acked);
    while (ait.GetNextAddress(dest))
        dests.Insert(dest);
#endif // ELASTIC_MCAST
}  // end Smf::FilterAckedTunnelPeers()

#ifdef ELASTIC_MCAST

// Relay address for an elastic update. On GRE the previous hop is the
// tunnel neighbor. UMP carries the forwarding source, which may be the
// origin rather than that neighbor.
static const ProtoAddress& TunnelElasticRelay(const Smf::Interface& iface,
                                              const ProtoAddress& prevHopAddr,
                                              MulticastFIB::UpstreamHistory* upstreamHistory)
{
    const bool gre = iface.IsGRE() || iface.IsKernelGre();
    const bool prevHopUsable = prevHopAddr.IsValid() &&
        !prevHopAddr.HostIsEqual(PROTO_ADDR_ANY) &&
        !prevHopAddr.HostIsEqual(PROTO_ADDR_ANY6);
    if (gre && prevHopUsable)
        return prevHopAddr;
    if (NULL != upstreamHistory)
        return upstreamHistory->GetAddress();
    return prevHopAddr;
}

static bool SameRelay(const ProtoAddress& a, const ProtoAddress& b)
{
    return a.IsValid() && b.IsValid() && a.HostIsEqual(b);
}

MulticastFIB::Entry* Smf::UpdateElasticRouting(unsigned int                   currentTick,
                                               const ProtoFlow::Description&  flowDescription,
                                               Interface&                     srcIface,
                                               const ProtoAddress&            prevHopAddr,
                                               MulticastFIB::UpstreamHistory* upstreamHistory,
                                               bool                           outbound,
                                               double                         advMetric,
                                               int                            dataTTL)
{

    // NOTE - if (advMetric >= 0) this indicates that "advertise" mode is running and
    //        either hop-based or ETX metric-based routing can be used.
    // This should be called _once_ for non-duplicate flow events (packet or EM-ADV reception) and only when
    // the "srcIface" is part of an elastic multicast interface group.
    if (GetDebugLevel() >= PL_DETAIL)
    {
        PLOG(PL_DETAIL, "Smf::UpdateElasticRouting() for flow ");
        flowDescription.Print();
        PLOG(PL_ALWAYS, " ...\n");
    }

    /*  This commented block always called FindBestMatch() ... newer code below
    MulticastFIB::Entry* fibEntry = NULL;
    MulticastFIB::Entry* match = mcast_fib.FindBestMatch(flowDescription);  // lighter-weight exhaustiveSearch=false match
    if (NULL != match)
    {
        if (GetDebugLevel() >= PL_DETAIL)
        {
            PLOG(PL_DETAIL, "Smf::UpdateElasticRouting() best match: ");
            match->GetFlowDescription().Print();
            PLOG(PL_ALWAYS, " (forwarding status: %d)\n", match->GetDefaultForwardingStatus());
        }
        if (MulticastFIB::DENY == match->GetDefaultForwardingStatus())
        {
            // Ignore the packet. I.e. if inbound, do nothing else pass through
            if (outbound)
            {
                // This instructs the controller to send the pass-through
                // outbound packet on the given interface.
                //dstIfArray[0] = srcIface.GetIndex();
                return match;  // caller should check for DENY status
            }
            else
            {
                return NULL;
            }
        }
        if (0 != match->GetSrcLength())  // TBD - implement a better rule (.e.g., exact match check) here
        {
            // It's a full match, so use for flow
            fibEntry = match;
            match = NULL;
        }
        // else it's a dst-only match so a flow entry needs to be created
    }
    */
    MulticastFIB::Entry* fibEntry = mcast_fib.FindEntry(flowDescription); // light-weight exact match lookup

    unsigned int pktCount = 0;
    unsigned int updateInterval = 0;
    bool updateController = false;
    bool sendAck = false;
    bool deny = false;
    // On GRE, use the tunnel previous hop rather than the UMP source.
    const ProtoAddress& relayAddr = TunnelElasticRelay(srcIface, prevHopAddr, upstreamHistory);
    if (NULL == fibEntry)
    {
        // This is a newly-detected flow, so we need to alert control plane!!!!!
        // TBD - implement default handling policies for new flows
        // (for now, we implement forwarding governed by default token bucket)
        if (NULL == (fibEntry = new MulticastFIB::Entry(flowDescription)))
        {
            PLOG(PL_ERROR, "Smf::UpdateElasticRouting() new MulticastFIB::Entry() error: %s\n", GetErrorString());
            return NULL;
        }
        fibEntry->SetDefaultForwardingStatus(default_forwarding_status);  // default inherited from ElasticForwarder
        // Newly-detected flow, so do "exhaustiveSearch=true" FindBestMatch() to get proper policy, etc
        MulticastFIB::Entry* match = mcast_fib.FindBestMatch(flowDescription, true);
        if (NULL != match)
        {
            if (MulticastFIB::DENY == match->GetDefaultForwardingStatus()) deny = true;
            if (GetDebugLevel() >= PL_INFO)
            {
                PLOG(PL_INFO, "Smf::UpdateElasticRouting() newly matched flow: ");
                fibEntry->GetFlowDescription().Print();
                PLOG(PL_ALWAYS, " matching: ");
                match->GetFlowDescription().Print();
                if (deny)
                    PLOG(PL_ALWAYS, " (DENY)\n");
                else
                    PLOG(PL_ALWAYS, "\n");
            }
            // CopyStatus() will bring in match->default_forwarding_status, etc
            if (!fibEntry->CopyStatus(*match))
            {
                PLOG(PL_ERROR, "Smf::UpdateElasticRouting() error: unable to copy entry status!\n");
                delete fibEntry;
                return NULL;
            }
        }
        else
        {
            if (GetDebugLevel() >= PL_INFO)
            {
                PLOG(PL_INFO, "Smf::UpdateElasticRouting() recv'd packet for newly detected flow ");
                fibEntry->GetFlowDescription().Print();
                PLOG(PL_ALWAYS, "\n");
            }
        }
        mcast_fib.InsertEntry(*fibEntry);
        // IGMP/static memberships are (*,G). Seed last-hop FORWARD on
        // this new (S,G) so the first packet is not stuck at LIMIT.
        if (NULL != mcast_controller)
        {
            ProtoAddress dstIp;
            flowDescription.GetDstAddr(dstIp);
            ProtoFlow::Description dstOnly(dstIp);
            MulticastFIB::MembershipTable::Iterator memIt(
                mcast_controller->AccessMembershipTable(), &dstOnly,
                ProtoFlow::Description::FLAG_DST);
            MulticastFIB::Membership* membership;
            while (NULL != (membership = memIt.GetNextEntry()))
            {
                if (membership->FlagIsSet(MulticastFIB::Membership::MANAGED) ||
                    membership->FlagIsSet(MulticastFIB::Membership::STATIC))
                {
                    fibEntry->SetForwardingStatus(membership->GetInterfaceIndex(),
                                                  MulticastFIB::FORWARD, true);
                }
            }
        }
        // Put the new, dynamically detected flow in our "active_list"
        mcast_fib.ActivateFlow(*fibEntry, currentTick);
        updateController = true;
    }
    else
    {
        if (GetDebugLevel() >= PL_DETAIL)
        {
            PLOG(PL_DETAIL, "Smf::UpdateElasticRouting() recv'd packet for flow ");
            flowDescription.Print();
            PLOG(PL_ALWAYS, " from relay %s for existing flow ", relayAddr.GetHostString());
            fibEntry->GetFlowDescription().Print();
            PLOG(PL_ALWAYS, " ackingStatus:%d\n", fibEntry->GetAckingStatus());
        }
        if (fibEntry->IsActive())
        {
            // Refresh active flow
            mcast_fib.RefreshFlow(*fibEntry, currentTick);
            if (fibEntry->UpdatePending())
                updateController = true;
        }
        else
        {
            // Reactivate idle flow
            if (GetDebugLevel() >= PL_DEBUG)
            {
                PLOG(PL_DEBUG, "Smf::UpdateElasticRouting() reactivating flow ");
                fibEntry->GetFlowDescription().Print();
                PLOG(PL_ALWAYS, "\n");
            }
            mcast_fib.ReactivateFlow(*fibEntry, currentTick);
            updateController = true;
        }
    }  // end if/else NULL == (fibEntry)

    if (deny)
    {
        // Ignore the packet. I.e. if inbound, do nothing else pass through
        if (outbound)
            return fibEntry;  // caller should check for DENY status
        else
            return NULL;
    }

    bool activateAdvertisements = false;
    if (updateController)
    {
        // New or reactivated flow ...
        MulticastFIB::ForwardingStatus fstatus = fibEntry->GetDefaultForwardingStatus();
        if ((MulticastFIB::HYBRID == fstatus) || (MulticastFIB::BLOCK == fstatus))
        {
            // We're advertising, so make sure controller advertisement_timer is activated
            activateAdvertisements = true;
        }
        pktCount = fibEntry->GetUpdateCount() - 1;
        updateInterval = fibEntry->GetUpdateInterval();
        fibEntry->Reset(currentTick);
    }

    // We track upstreams regardless of ackingStatus so we can be more responsive
    // to send an EM-ACK upon topology changes, etc
    if (!outbound) // && fibEntry->GetAckingStatus())
    {
        ASSERT(0 != fibEntry->GetFlowDescription().GetSrcLength());
        // Get (or create if needed) upstream relay info
        MulticastFIB::UpstreamRelay* upstreamRelay = fibEntry->FindUpstreamRelay(relayAddr);
        if (NULL == upstreamRelay)
        {
            // New upstream relay ...
            if (NULL == (upstreamRelay = fibEntry->AddUpstreamRelay(relayAddr, srcIface.GetIndex())))
            {
                PLOG(PL_ERROR, "Smf::UpdateElasticRouting() error: unable to add new upstream relay\n");
                return NULL;
            }
            PLOG(PL_DEBUG, "Smf::UpdateElasticRouting() NEW UpstreamRelay %s ifaceIndex:%d\n", relayAddr.GetHostString(), srcIface.GetIndex());
            //updateController = true;  // new upstream, so update controller
            if (fibEntry->GetAckingStatus())
            {
                sendAck = true;
                upstreamRelay->SetStatus(MulticastFIB::UpstreamRelay::PRIMARY);
                //if (NULL != upstreamHistory) upstreamHistory->IncrementActiveFlowCount();
            }
            upstreamRelay->Reset(currentTick);
            //pktCount = 1;
            //updateInterval = 0;
        }
        else
        {
            upstreamRelay->Refresh(currentTick);  // TBD - have "Refresh()" return acking interval?
            // Existing upstream relay.  Acking controller when needed.
            if (fibEntry->GetAckingStatus())
            {
                //pktCount = upstreamRelay->GetUpdateCount() - 1;
                //updateInterval = upstreamRelay->GetUpdateInterval();
                // We always ack EM_ADV to be responsive to topology changes
                // TBD - perhaps should pass a variable "bool advertisement"
                // to explicitly denote this case instead of inferring from
                // the advMetric value ...
                if (upstreamRelay->AckPending(*fibEntry) || (advMetric >= 0.0))
                {
                    sendAck = true;
                    //updateController = true;
                    upstreamRelay->Reset(currentTick);
                    if (MulticastFIB::UpstreamRelay::NULLARY == upstreamRelay->GetStatus())
                    {
                        upstreamRelay->SetStatus(MulticastFIB::UpstreamRelay::PRIMARY);
                        //if (NULL != upstreamHistory) upstreamHistory->IncrementActiveFlowCount();
                    }
                }
            }
        }
        // Make sure the "best upstream relay" has the most recent metric/link quality for this upstream
        if ((NULL != upstreamHistory) &&
            SameRelay(upstreamHistory->GetAddress(), relayAddr))
            upstreamRelay->SetLinkQuality(upstreamHistory->GetLinkQuality());
        if (dataTTL >= 0)
            upstreamRelay->NoteDataTTL((UINT8)dataTTL);
        if (advMetric >= 0.0)
            upstreamRelay->SetAdvMetric(advMetric);
        if (sendAck)
        {
            char ifaceName[IF_NAME_MAX+1];
            ProtoNet::GetInterfaceName(srcIface.GetIndex(), ifaceName, IF_NAME_MAX);
            MulticastFIB::UpstreamRelay* prevUpstream = fibEntry->GetCurrentUpstreamRelay();
            //if (srcIface.UseETX())
            if (advMetric >= 0.0)  // this means we are in "advertise" mode handling an advertisement
            {

                MulticastFIB::UpstreamRelay* bestRelay = fibEntry->GetBestUpstreamRelay(currentTick);
                if (NULL != bestRelay)
                {
                    if (bestRelay != upstreamRelay)
                    {
                        if (GetDebugLevel() >= PL_DEBUG)
                        {
                            PLOG(PL_DEBUG, "Smf::UpdateElasticRouting() %s is not the best relay ", upstreamRelay->GetAddress().GetHostString());
                            PLOG(PL_ALWAYS, "(%s) ...\n", bestRelay->GetAddress().GetHostString());
                        }
                        sendAck = false;  // don't ack this relay if it's not the best one
                        upstreamRelay->Preset(fibEntry->GetAckingCountThreshold());  // this will stimulate an immediate ACK if this relay becomes viable again
                        if (MulticastFIB::UpstreamRelay::NULLARY != upstreamRelay->GetStatus())
                        {
                            upstreamRelay->SetStatus(MulticastFIB::UpstreamRelay::NULLARY);
                            //if (NULL != upstreamHistory) upstreamHistory->DecrementActiveFlowCount();
                        }
                    }
                    else if (MulticastFIB::UpstreamRelay::NULLARY == upstreamRelay->GetStatus())
                    {
                        // This won't occur since status was set above, but in case we change
                        // the logic ...
                        upstreamRelay->SetStatus(MulticastFIB::UpstreamRelay::PRIMARY);
                        //if (NULL != upstreamHistory) upstreamHistory->IncrementActiveFlowCount();
                    }
                }
            }
            else
            {
                upstreamRelay->SetStatus(MulticastFIB::UpstreamRelay::PRIMARY);  // all relays are primary in this mode
                fibEntry->SetCurrentUpstreamRelay(upstreamRelay);
            }
            MulticastFIB::UpstreamRelay* currentUpstream = fibEntry->GetCurrentUpstreamRelay();
            if (currentUpstream != prevUpstream)
                mcast_controller->OnUpstreamRelayChange(flowDescription, currentUpstream->GetAddress(), currentUpstream->GetAdvAddr());
        }
    }  // end if (!outbound)
    if (updateController)
    {
        // Report how many packets seen for this flow and interval from this upstream relay since last update
        // (TBD - if controller and forwarder have shared FIB, this could be economized)
        mcast_controller->Update(fibEntry->GetFlowDescription(), srcIface.GetIndex(), prevHopAddr, pktCount, updateInterval,
                                fibEntry->GetAckingStatus(), activateAdvertisements);
    }
    if (sendAck)
    {
        char ifaceName[IF_NAME_MAX+1];
        ProtoNet::GetInterfaceName(srcIface.GetIndex(), ifaceName, IF_NAME_MAX);
        if (SendAck(srcIface, relayAddr, fibEntry->GetFlowDescription()))
            PLOG(PL_DETAIL, "Sending EM_ACK to relay %s ...\n", relayAddr.GetHostString());
        else
            PLOG(PL_ERROR, "Smf::UpdateElasticRouting() error: EM_ACK transmission failure\n");
    }  // end if (sendAck)
    return fibEntry;
}  // end MulticastFIB::Entry* Smf::UpdateElasticRouting()

void Smf::HandleAdv(unsigned int                    currentTick,
                    ElasticAdv&                     elasticAdv,
                    Interface&                      srcIface,
                    const ProtoAddress&             prevHopAddr,
                    const ProtoAddress&             msgSrc,
                    MulticastFIB::UpstreamHistory*  upstreamHistory)
{
    ProtoAddress advIp, srcIp, dstIp;
    elasticAdv.GetAdvAddr(advIp);
    elasticAdv.GetDstAddr(dstIp);
    elasticAdv.GetSrcAddr(srcIp);
    UINT8 trafficClass = elasticAdv.GetTrafficClass();
    ProtoPktIP::Protocol protocol = elasticAdv.GetProtocol();
    ProtoFlow::Description flowDescription(dstIp, srcIp, trafficClass, protocol);

    //const ProtoAddress& relayAddr = (NULL != upstreamHistory) ? upstreamHistory->GetAddress() : prevHopAddr;
    if (GetDebugLevel() >= PL_DEBUG)
    {
        PLOG(PL_DEBUG, "Smf::HandleAdv() handling EM_ADV from src>%s: ", msgSrc.GetHostString());
        PLOG(PL_ALWAYS, "adv>%s id>%hu ttl>%u hopCount:%u metric>%lf flow>", advIp.GetHostString(), elasticAdv.GetId(),
              (unsigned int)elasticAdv.GetTTL(), (unsigned int) elasticAdv.GetHopCount(), elasticAdv.GetMetric());
        flowDescription.Print();
        PLOG(PL_ALWAYS, "\n");
    }

    if (IsOwnAddress(advIp) || IsOwnAddress(srcIp)|| (dstIp.IsUnicast() && IsOwnAddress(dstIp)))
        return; // ignore advertisements for our own flows

    // Update our MulticastFIB as if this were a packet received.

    char flowId[34];  // worst case is  IPV6 <dpdType:proto:srcAddr:dstAddr> w/ taggerID a IPv6 addr (8 + 8 + 2*128 bits)
    unsigned int flowIdSize = (34*8);
    char pktId[16+2];  // worst case is IPv6 advertiser and 16-bit ElasticAdv ID
    unsigned int pktIdSize = 18*8;  // in bits

    flowId[0] = (char)255;  // fake 'dpdType' to differentiate advertisements within dup table (TBD - do this for all DPD entries???)
    switch (srcIp.GetType())
    {
        case ProtoAddress::IPv4:
            // flowId is nonce:proto:src:dst, 8 + 8 + 32 + 32 bits
            flowId[1] = (char)protocol;
            memcpy(flowId+2, srcIp.GetRawHostAddress(), 4);
            memcpy(flowId+6, dstIp.GetRawHostAddress(), 4);
            flowIdSize = (8 + 8 + 32 + 32);
            break;
        case ProtoAddress::IPv6:
            // flowId is nonce:proto:src:dst, 8 + 8 + 128 + 128 bits
            flowId[1] = (char)protocol;
            memcpy(flowId+2, srcIp.GetRawHostAddress(), 16);
            memcpy(flowId+18, dstIp.GetRawHostAddress(), 16);
            flowIdSize = (8 + 8 + 128 + 128);
            break;
        default:
            return;
    }
    memcpy(pktId, advIp.GetRawHostAddress(), advIp.GetLength());
    UINT16 advId = elasticAdv.GetId();  // no need to do Endian swap since this is farm use only
    memcpy(pktId + advIp.GetLength(), &advId, 2);
    pktIdSize = (advIp.GetLength() + 2) * 8;

    const ProtoAddress& relayAddr = TunnelElasticRelay(srcIface, prevHopAddr, upstreamHistory);

    if (srcIface.IsDuplicatePkt(current_update_time, flowId, flowIdSize, pktId, pktIdSize))
    {
        PLOG(PL_DEBUG, "Smf::HandleAdv() duplicate EM_ADV\n");
        // Update the upstream relay metric and link quality even though this won't excite
        // further actions
        MulticastFIB::Entry* fibEntry = mcast_fib.FindBestMatch(flowDescription);
        if (NULL == fibEntry) return; // do nothing
        MulticastFIB::UpstreamRelay* upstreamRelay = fibEntry->FindUpstreamRelay(relayAddr);
        if (NULL == upstreamRelay)
        {
            // New upstream relay ...
            if (NULL == (upstreamRelay = fibEntry->AddUpstreamRelay(relayAddr, srcIface.GetIndex())))
            {
                PLOG(PL_ERROR, "Smf::HandleAdv() error: unable to add new upstream relay\n");
                return;
            }
            PLOG(PL_DEBUG, "Smf::HandleAdv() NEW UpstreamRelay %s ifaceIndex:%d\n", relayAddr.GetHostString(), srcIface.GetIndex());
            upstreamRelay->Reset(currentTick);
        }
        upstreamRelay->UpdateAdvertisementState(currentTick, advIp, elasticAdv.GetId(),  &elasticAdv);
        //upstreamRelay->SetAdvMetric(elasticAdv.GetMetric());
        //upstreamRelay->SetAdvTTL(elasticAdv.GetTTL());
        //upstreamRelay->SetAdvHopCount(elasticAdv.GetHopCount());
        if ((NULL != upstreamHistory) &&
            SameRelay(upstreamHistory->GetAddress(), relayAddr))
            upstreamRelay->SetLinkQuality(upstreamHistory->GetLinkQuality());
        return;  // do nothing else, this is a duplicate EM_ADV message
    }

    MulticastFIB::Entry* fibEntry =
        UpdateElasticRouting(currentTick, flowDescription, srcIface, prevHopAddr, upstreamHistory, false, elasticAdv.GetMetric(), -1);

    if ((NULL != fibEntry) && (MulticastFIB::DENY != fibEntry->GetDefaultForwardingStatus()))
    {
        // Set the current FIB AdvAddr and AdvId
        MulticastFIB::UpstreamRelay* upstreamRelay = fibEntry->FindUpstreamRelay(relayAddr);
        if (NULL != upstreamRelay)
        {
            PLOG(PL_DEBUG, "Smf::HandleAdv() saving EM_ADV info id:%hu metric:%lf for relay: %s\n",
                            advId, elasticAdv.GetMetric(), upstreamRelay->GetAddress().GetHostString());
            upstreamRelay->UpdateAdvertisementState(currentTick, advIp, elasticAdv.GetId(),  &elasticAdv);
            if ((NULL != upstreamHistory) &&
                SameRelay(upstreamHistory->GetAddress(), relayAddr))
                upstreamRelay->SetLinkQuality(upstreamHistory->GetLinkQuality());
        }
        else
        {
            PLOG(PL_ERROR, "Smf::HandleAdv() error: no upstream relay state established?!\n");
        }
    }
}  // end Smf::HandleAdv()


// Call this to get upstreamHistory for the given "ipPkt" and sequence number embedded
// Call at the beginning of packet processing and then pass the returned "upstreamHistory"
// and "upstreamSeq" to the UpdateUpstreamHistory() method later.
MulticastFIB::UpstreamHistory* Smf::GetUpstreamHistory(Interface&    srcIface,
                                                       ProtoPktIP&   ipPkt,
                                                       UINT16&       upstreamSeq)   // output
{
    // This establishes and/or updates an UpstreamHistory if Upstream Multicast Packet (UMP) header option is present
    // Only call on inbound packets
    MulticastFIB::UpstreamHistory* upstreamHistory = NULL;
    ProtoAddress upstreamAddr;
    if (4 == ipPkt.GetVersion())
    {
        // Check for UMP header option and use that as upstream relay address if present
        ProtoPktIPv4::Option::Iterator iterator(ipPkt);
        ProtoPktIPv4::Option option;
        while (iterator.GetNextOption(option))
        {
            if (ProtoPktIPv4::Option::UMP == option.GetType())
            {
                ProtoPktUMP& ump = static_cast<ProtoPktUMP&>(option);
                ump.GetSrcAddr(upstreamAddr);
                upstreamSeq = ump.GetSequence();  // save for later
                break;
            }
        }
    }
    if (upstreamAddr.IsValid())
    {
        // The "upstreamHistory" state is kept independently of the "upstreamRelay" state because the
        // upstreamRelay state is kept per-flow while the upstreamHistory (for reliable forwarding
        // opertation) spans transmissions by the upstreamRelay for _all_ flows.
        upstreamHistory = srcIface.FindUpstreamHistory(upstreamAddr);
        if (NULL == upstreamHistory)
        {
            if (NULL != (upstreamHistory = new MulticastFIB::UpstreamHistory(upstreamAddr)))
            {
                srcIface.AddUpstreamHistory(*upstreamHistory);
                upstreamHistory->SetSequence(upstreamSeq);

            }
            else
            {
                PLOG(PL_ERROR, "Smf::GetUpstreamHistory() new UpstreamHistory error: %s\n", GetErrorString());
            }
        }
    }
    return upstreamHistory;
}  // end Smf::GetUpstreamHistory()

unsigned int Smf::UpdateUpstreamHistory(unsigned int                   currentTick,
                                        Interface&                     srcIface,
                                        MulticastFIB::UpstreamHistory& upstreamHistory,
                                        UINT16                         pktSeq) // new packet sequence number
{
    // This updates the "upstreamHistory" and sends a NACK as needed
    // 1) Check if NACK is needed.
    UINT16 nackCount = 0;
    INT16 seqDelta = pktSeq - upstreamHistory.GetSequence();
    if ((seqDelta > 2*REPAIR_DELTA_MAX) || (seqDelta < -4*REPAIR_DELTA_MAX))
        seqDelta = 0;
    else if (seqDelta > REPAIR_DELTA_MAX)
        seqDelta = REPAIR_DELTA_MAX;
    if (seqDelta > 1)
    {
        nackCount = seqDelta - 1;
    }

    // Update link quality estimate
    if (seqDelta >= 0)
    {
        upstreamHistory.UpdateLossEstimate(nackCount);
        upstreamHistory.SetSequence(pktSeq);
    }
    // Refresh this active upstreamHistory
    upstreamHistory.Refresh(currentTick, true);
    upstreamHistory.ResetIdleCount();
    return nackCount;
}  // end Smf::UpdateUpstreamHistory()

 void Smf::SendNack(Interface&                     srcIface,
                    MulticastFIB::UpstreamHistory& upstreamHistory,
                    UINT16                         pktSeq, // new packet sequence number
                    UINT16                         nackCount)
 {
    // Build an ElasticNack/UDP/IP/ETH frame
    UINT32 frameBuffer[1400/4];
    const unsigned int FRAME_MAX = 1400/4 - 2;  // offset for alignment purpose
    UINT16* ethBuffer = ((UINT16*)frameBuffer) + 1;
    ProtoPktETH ethPkt(ethBuffer, FRAME_MAX);
    ethPkt.SetDstAddr(ElasticNack::ELASTIC_MAC);
    ethPkt.SetSrcAddr(srcIface.GetInterfaceAddress());
    ethPkt.SetType(ProtoPktETH::IP);  // TBD - based upon IP address type
    ProtoPktIPv4 ip4Pkt(ethPkt.AccessPayload(), FRAME_MAX - 14);
    ip4Pkt.SetTTL(1);
    ip4Pkt.SetProtocol(ProtoPktIP::UDP);
    ip4Pkt.SetSrcAddr(srcIface.GetIpAddress());
    ip4Pkt.SetDstAddr(ElasticNack::ELASTIC_ADDR);

    ProtoPktUDP udpPkt(ip4Pkt.AccessPayload(), FRAME_MAX - 14 - 20, false);
    udpPkt.SetSrcPort(ElasticNack::ELASTIC_PORT);
    udpPkt.SetDstPort(ElasticNack::ELASTIC_PORT);

    ElasticNack nack(udpPkt.AccessPayload(), FRAME_MAX - 14 - 28, false);
    // Note UMP header option only supports IPv4
    // (TBD - support other options ... e.g., IPv6 header extension, etc)

    ElasticNack::AddressType utype = ElasticNack::ADDR_INVALID;
    switch (upstreamHistory.GetAddress().GetType())
    {
        case ProtoAddress::IPv4:
            utype = ElasticNack::ADDR_IPV4;
            break;
        default:
            PLOG(PL_ERROR, "Smf::SendNack() error: unsupported upstream address type!\n");
            break;
    }
    if (ElasticNack::ADDR_INVALID != utype)
    {

        nack.SetUpstreamAddress(upstreamHistory.GetAddress());
        nack.SetSeqStart(pktSeq - nackCount);
        nack.SetSeqStop(pktSeq - 1);
        udpPkt.SetPayloadLength(nack.GetLength());
        ip4Pkt.SetPayloadLength(udpPkt.GetLength());
        udpPkt.FinalizeChecksum(ip4Pkt);
        if (srcIface.SetUMPOption(ip4Pkt, false))
        {
            ethPkt.SetPayloadLength(ip4Pkt.GetLength());
            // Cache the packet for possible repair if NACKed
            //UINT16 umpSequence = srcIface.GetUmpSequence();
            //CachePacket(srcIface, umpSequence, (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
        }
        else
        {
            ethPkt.SetPayloadLength(ip4Pkt.GetLength());
        }
        ip4Pkt.FinalizeChecksum();
        output_mechanism->SendFrame(srcIface.GetIndex(), (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
    }
 }  // end Smf::SendNack()

bool Smf::FindTunnelUnicastPeer(unsigned int ifaceIndex, const ProtoAddress& addr,
                                ProtoAddress& dest)
{
    if (!addr.IsValid() || (ProtoAddress::ETH == addr.GetType()) ||
        addr.IsMulticast() ||
        addr.HostIsEqual(PROTO_ADDR_ANY) || addr.HostIsEqual(PROTO_ADDR_ANY6))
        return false;
    InterfaceInfoTable::Iterator iterator(iface_info_table);
    InterfaceInfo* info;
    while (NULL != (info = iterator.GetNextItem()))
    {
        if (info->GetIndex() != ifaceIndex)
            continue;
        const ProtoAddress& remote = info->GetRemoteAddress();
        if (remote.IsValid() && remote.IsUnicast() && remote.HostIsEqual(addr))
        {
            dest = remote;
            return true;
        }
    }
    Interface* iface = GetInterface(ifaceIndex);
    if (NULL != iface)
    {
        const ProtoAddress* underlay =
            static_cast<const ProtoAddress*>(iface->AccessLearnedOverlays().GetUserData(addr));
        if ((NULL != underlay) && underlay->IsValid() && underlay->IsUnicast())
        {
            dest = *underlay;
            return true;
        }
    }
    return false;
}

namespace {
struct OverlayNeighCtx
{
    const ProtoAddress* underlay;
    ProtoAddress*       overlay;
    bool                found;
};

bool OverlayNeighHandler(unsigned int        /*ifIndex*/,
                         const ProtoAddress& dst,
                         const ProtoAddress& lladdr,
                         unsigned short      /*ndmState*/,
                         void*               userData)
{
    OverlayNeighCtx* ctx = static_cast<OverlayNeighCtx*>(userData);
    if ((NULL == ctx) || ctx->found)
        return false;
    if (lladdr.IsValid() && lladdr.IsUnicast() &&
        lladdr.HostIsEqual(*ctx->underlay) &&
        dst.IsValid() && dst.IsUnicast() &&
        (ProtoAddress::ETH != dst.GetType()))
    {
        *ctx->overlay = dst;
        ctx->found = true;
        return false;
    }
    return true;
}
}  // namespace

bool Smf::FindOverlayForUnderlay(unsigned int ifaceIndex, const ProtoAddress& underlay,
                                 ProtoAddress& overlay)
{
    Interface* iface = GetInterface(ifaceIndex);
    if ((NULL == iface) || !underlay.IsValid() || !underlay.IsUnicast())
        return false;
    ProtoAddressList& learned = iface->AccessLearnedOverlays();
    ProtoAddress ov;
    ProtoAddressList::Iterator it(learned);
    while (it.GetNextAddress(ov))
    {
        const ProtoAddress* ul = static_cast<const ProtoAddress*>(learned.GetUserData(ov));
        if ((NULL != ul) && ul->HostIsEqual(underlay))
        {
            overlay = ov;
            return true;
        }
    }
    // Explicit-map receivers do not populate learned_overlays. The
    // static NBMA table is kernel ip neigh on gre1 (overlay -> underlay).
    OverlayNeighCtx ctx;
    ctx.underlay = &underlay;
    ctx.overlay = &overlay;
    ctx.found = false;
    ProtoNet::GetInterfaceNeighbors(ifaceIndex, OverlayNeighHandler, &ctx);
    return ctx.found;
}

namespace {
struct UnderlayNeighCtx
{
    const ProtoAddress* overlay;
    ProtoAddress*       underlay;
    bool                found;
};

bool UnderlayNeighHandler(unsigned int        /*ifIndex*/,
                          const ProtoAddress& dst,
                          const ProtoAddress& lladdr,
                          unsigned short      /*ndmState*/,
                          void*               userData)
{
    UnderlayNeighCtx* ctx = static_cast<UnderlayNeighCtx*>(userData);
    if ((NULL == ctx) || ctx->found)
        return false;
    if (dst.IsValid() && dst.HostIsEqual(*ctx->overlay) &&
        lladdr.IsValid() && lladdr.IsUnicast() &&
        (ProtoAddress::ETH != lladdr.GetType()))
    {
        *ctx->underlay = lladdr;
        ctx->found = true;
        return false;
    }
    return true;
}
}  // namespace

bool Smf::FindUnderlayForOverlay(unsigned int ifaceIndex, const ProtoAddress& overlay,
                                 ProtoAddress& underlay)
{
    if (!overlay.IsValid() || !overlay.IsUnicast() ||
        (ProtoAddress::ETH == overlay.GetType()))
        return false;
    // Static NBMA and NHRP: kernel ip neigh on the GRE device maps
    // overlay -> underlay.
    UnderlayNeighCtx ctx;
    ctx.overlay = &overlay;
    ctx.underlay = &underlay;
    ctx.found = false;
    ProtoNet::GetInterfaceNeighbors(ifaceIndex, UnderlayNeighHandler, &ctx);
    return ctx.found;
}  // end Smf::FindUnderlayForOverlay()

bool Smf::ResolveTunnelUnderlay(Interface& iface, const ProtoAddress& relay,
                                ProtoAddress& underlay)
{
    if (!relay.IsValid() || !relay.IsUnicast() ||
        (ProtoAddress::ETH == relay.GetType()))
        return false;
    // 1) Seen as the outer source of a packet received on this device.
    if (iface.IsTunnelNeighbor(relay))
    {
        underlay = relay;
        return true;
    }
    // 2) A mapped or learned unicast remote, or a learned overlay.
    if (FindTunnelUnicastPeer(iface.GetIndex(), relay, underlay))
        return true;
    // 3) An overlay address in the kernel neighbor table.
    return FindUnderlayForOverlay(iface.GetIndex(), relay, underlay);
}  // end Smf::ResolveTunnelUnderlay()

unsigned int Smf::FindInterfaceByLocalEndpoint(const ProtoAddress& addr)
{
    if (!addr.IsValid() ||
        addr.HostIsEqual(PROTO_ADDR_ANY) ||
        addr.HostIsEqual(PROTO_ADDR_ANY6))
        return 0;
    InterfaceList::Iterator it(iface_list);
    Interface* iface;
    while (NULL != (iface = it.GetNextInterface()))
    {
        const ProtoAddress& tunLocal = iface->GetTunnelLocalAddress();
        if (tunLocal.IsValid() && tunLocal.HostIsEqual(addr))
            return iface->GetIndex();
        const ProtoAddress& ip = iface->GetIpAddress();
        if (ip.IsValid() && (ProtoAddress::ETH != ip.GetType()) && ip.HostIsEqual(addr))
            return iface->GetIndex();
    }
    return 0;
}

bool Smf::SendAck(unsigned int                  ifaceIndex,   // interface it goes out on
                  const ProtoAddress&           upstreamAddr, // upstream to address it to
                  const ProtoFlow::Description& flowDescription)
{
    Interface* iface = GetInterface(ifaceIndex);
    if (NULL == iface)
    {
        PLOG(PL_ERROR, "Smf::SendAck() unknown interface index?!\n");
        return false;
    }
    return SendAck(*iface, upstreamAddr, flowDescription);
}  // end Smf::SendAck(ifaceIndex)

bool Smf::SendAck(Interface&                    iface,        // interface it goes out on
                  const ProtoAddress&           upstreamAddr, // upstream to address it to
                  const ProtoFlow::Description& flowDescription)
{
    // Buid Elastic Ack message (IPv4 only at moment)
    const ProtoAddress& dstMac = (ProtoAddress::ETH == upstreamAddr.GetType()) ? upstreamAddr : ElasticNack::ELASTIC_MAC;

    const bool mgre = iface.IsGRE() &&
        (!iface.GetTunnelRemoteAddress().IsValid() ||
         iface.GetTunnelRemoteAddress().HostIsEqual(PROTO_ADDR_ANY) ||
         iface.GetTunnelRemoteAddress().HostIsEqual(PROTO_ADDR_ANY6));
    // P2P GRE uses tunnel local as ACK src. mGRE/ETH use the iface IP
    // (overlay on gre1); fall back to tunnel local if that is unset.
    ProtoAddress srcIp;
    if (iface.IsGRE() && !mgre)
        srcIp = iface.GetTunnelLocalAddress();
    else if (iface.GetIpAddress().IsValid() && (ProtoAddress::ETH != iface.GetIpAddress().GetType()))
        srcIp = iface.GetIpAddress();
    else
        srcIp = iface.GetTunnelLocalAddress();
    if (!srcIp.IsValid() || (ProtoAddress::ETH == srcIp.GetType()))
    {
        PLOG(PL_WARN, "Smf::SendAck()  no IP address on interface %s!\n", iface.GetNameStr());
        return false;
    }
    // GRE destination. Point-to-point GRE has one remote, and a device
    // whose remote is a multicast group reaches every neighbor with one
    // send. On any other multipoint GRE device, unicast the ACK to the
    // relay's underlay address. That address must be a known GRE peer:
    // a flow source or an unknown overlay address is never used as a GRE
    // destination. If the relay cannot be resolved, send to every peer.
    // Every copy carries the relay as its upstream address, and only the
    // node that owns that address applies it.
    const bool gre = iface.IsGRE() || iface.IsKernelGre();
    const bool groupRemote = iface.IsKernelGre() ? iface.HasGreGroupRemote() :
        (iface.GetTunnelRemoteAddress().IsValid() && iface.GetTunnelRemoteAddress().IsMulticast());
    const bool multipoint = gre && !iface.IsP2PGre() && !groupRemote;
    ProtoAddress ackDst = ElasticAck::ELASTIC_ADDR;
    ProtoAddress mgrePeer;
    if (multipoint)
    {
        if (ResolveTunnelUnderlay(iface, upstreamAddr, mgrePeer))
        {
            // Unicast the inner dest to the peer overlay when known, so the
            // peer's GRE device delivers it as a local packet.
            ProtoAddress overlay;
            if (FindOverlayForUnderlay(iface.GetIndex(), mgrePeer, overlay))
                ackDst = overlay;
        }
        else
        {
            PLOG(PL_DEBUG, "Smf::SendAck() %s: relay %s is not a known GRE peer; "
                 "sending EM_ACK to every peer\n", iface.GetNameStr(), upstreamAddr.GetHostString());
        }
    }
    UINT32 buffer[1416/4];
    unsigned int bufferLen = 1416;
    unsigned int frameMax = bufferLen - 2;  // offset by 2 bytes to maintain alignment for ProtoPktIP
    UINT16* ethBuffer = ((UINT16*)buffer) + 1;  // offset for IP packet alignment
    ProtoPktETH ethPkt(ethBuffer, frameMax);
    if (iface.GetInterfaceAddress().IsValid())  // GRE interfaces may not have a valid hardware address
        ethPkt.SetSrcAddr(iface.GetInterfaceAddress());
    ethPkt.SetDstAddr(dstMac);
    ethPkt.SetType(ProtoPktETH::IP);  // TBD - base upon IP address type
    ProtoPktIPv4 ip4Pkt(ethPkt.AccessPayload(), ethPkt.GetBufferLength() - ethPkt.GetHeaderLength());
    ip4Pkt.SetTTL(5);
    ip4Pkt.SetProtocol(ProtoPktIP::UDP);
    ip4Pkt.SetSrcAddr(srcIp);
    ip4Pkt.SetDstAddr(ackDst);
    ProtoPktUDP udpPkt(ip4Pkt.AccessPayload(), ip4Pkt.GetBufferLength() - ip4Pkt.GetHeaderLength() - ProtoPktUMP::GetOptionLength(), false);
    udpPkt.SetSrcPort(ElasticAck::ELASTIC_PORT);
    udpPkt.SetDstPort(ElasticAck::ELASTIC_PORT);

    ElasticAck ack(udpPkt.AccessPayload(), udpPkt.GetBufferLength() - udpPkt.GetHeaderLength(), false);
    ack.InitIntoBuffer();
    ack.SetProtocol(flowDescription.GetProtocol());
    ack.SetTrafficClass(flowDescription.GetTrafficClass());
    ElasticAck::AddressType addrType;
    switch (flowDescription.GetDstLength())
    {
        case 4:
            addrType = ElasticAck::ADDR_IPV4;
            break;
        //case 16:
        //    addrType = ElasticAck::ADDR_IPV6;
        //    break;
        default:
            PLOG(PL_ERROR, "Smf::SendAck() error: unsupported or invalid flow dst address\n");
            return false;
    }
    if (flowDescription.GetSrcLength() != flowDescription.GetDstLength())
    {
        PLOG(PL_ERROR, "Smf::SendAck() error: non-matching flow dst/src address types\n");
        return false;
    }
    ack.SetDstAddr(addrType, flowDescription.GetDstPtr(), flowDescription.GetDstLength());
    ack.SetSrcAddr(addrType, flowDescription.GetSrcPtr(), flowDescription.GetSrcLength());
    ack.AppendUpstreamAddr(upstreamAddr);

    udpPkt.SetPayloadLength(ack.GetLength());
    ip4Pkt.SetPayloadLength(udpPkt.GetLength());
    udpPkt.FinalizeChecksum(ip4Pkt);

    if (iface.UseETX())
    {
        // Apply Upstream Multicast Packet header option on iterfaces configured for "reliable forwarding"
        UINT16 umpSequence = iface.GetUmpSequence();
        if (iface.SetUMPOption(ip4Pkt, true))
        {
            ethPkt.SetPayloadLength(ip4Pkt.GetLength());
            // Cache the packet for possible repair if NACKed
            if (iface.IsReliable())
                CachePacket(iface, umpSequence, (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
        }
        else
        {
            ethPkt.SetPayloadLength(ip4Pkt.GetLength());
        }
    }
    else
    {
        ethPkt.SetPayloadLength(ip4Pkt.GetLength());
    }
    ip4Pkt.FinalizeChecksum();

    if (GetDebugLevel() >= PL_DEBUG)
    {
        PLOG(PL_DEBUG, "nrlsmf: sending EM_ACK (len:%u) for flow \"", ethPkt.GetLength());
        flowDescription.Print();  // to debug output or log
        // GetHostString() without a buffer reuses one static buffer.
        char relayStr[64], dstStr[64], greStr[64];
        upstreamAddr.GetHostString(relayStr, sizeof(relayStr));
        ackDst.GetHostString(dstStr, sizeof(dstStr));
        if (multipoint && mgrePeer.IsValid())
            mgrePeer.GetHostString(greStr, sizeof(greStr));
        else
            strncpy(greStr, multipoint ? "all-peers" : "-", sizeof(greStr));
        greStr[sizeof(greStr) - 1] = '\0';
        PLOG(PL_ALWAYS, " to relay %s via interface index %d dest %s gre %s\n",
             relayStr, iface.GetIndex(), dstStr, greStr);
    }

    // TBD - Implement ACK rate limiter by bundling multiple flow acks for common upstream relay
    // (i.e. do this with a timer and some sort of helper classes)
    if (multipoint)
    {
        ProtoAddress mcastUnderlay;
        if (mgrePeer.IsValid())
            return output_mechanism->SendFrameTo(iface.GetIndex(), (char*)ethPkt.GetBuffer(),
                                                 ethPkt.GetLength(), mgrePeer);
        if (GetTunnelMulticastRemote(iface.GetIndex(), mcastUnderlay))
            return output_mechanism->SendFrameTo(iface.GetIndex(), (char*)ethPkt.GetBuffer(),
                                                 ethPkt.GetLength(), mcastUnderlay);
    }
    // Ethernet, point-to-point GRE, a multicast-group remote, or every
    // mapped multipoint GRE peer.
    return output_mechanism->SendFrame(iface.GetIndex(), (char*)ethPkt.GetBuffer(), ethPkt.GetLength());

}  // end Smf::SendAck()

#endif // ELASTIC_MCAST

#ifdef ELASTIC_MCAST
bool Smf::CreatePacketCache(Interface& iface, unsigned int cacheSize)
{
    SmfCache* cache = cache_table.FindQueue(iface.GetIpAddress());
    if (NULL == cache)
    {
        cache = new SmfCache(iface.GetIpAddress());
        if (NULL != cache)
        {
            cache_table.Insert(*cache);
        }
        else
        {
            PLOG(PL_ERROR, "Smf::CreateCache() new SmfCache() error: %s\n", GetErrorString());
            return false;
        }
    }
    cache->SetQueueLimit(cacheSize);
    cache->SetUserData(&iface);
    return true;
}  // end Smf::CreateCache()

bool Smf::CachePacket(const Interface& iface, UINT16 sequence, char* frameBuffer, unsigned int frameLength)
{

    // TBD - a more efficent packet caching scheme would be to maintain a cache cased upon
    //       the DPD id for the packet for storing the packet, _and_ a separate per-interface
    //       "index-based" (i.e., sequence-based) lookup table with entries that reference
    //       the cached packets.  This avoids caching multiple copies of the same packet
    //       (i.e. for different interfaces).

    if (frameLength > SmfIndexedPacket::PKT_SIZE_MAX)
    {
        PLOG(PL_ERROR, "Smf::CachePacket() error: packet exceeds maximum packet size\n");
        return false;
    }
    /*else if (frameLength < 200)
    {
        // This 'hack' was to have NORM ACK/NACK message bypass hop-by-hop ARQ
        return true;
    }*/

    SmfCache* cache = cache_table.FindQueue(iface.GetIpAddress());
    if (NULL == cache)
    {
        PLOG(PL_ERROR, "Smf::CachePacket() error: no cache for interface address: %s\n", iface.GetIpAddress().GetHostString());
        return false;
    }
    SmfIndexedPacket* pkt = NULL;
    if (cache->GetQueueLength() < (unsigned int)cache->GetQueueLimit())
    {
        pkt = indexed_pkt_pool.Get();
        if (NULL == pkt)
             pkt = new SmfIndexedPacket();
        if (NULL == pkt)
        {
            PLOG(PL_ERROR, "Smf::CachePacket() new SmfIndexedPacket() error: %s\n", GetErrorString());
            pkt = cache->DequeuePacket();  // use an older packet
        }
    }
    else
    {
        pkt = cache->DequeuePacket();
    }
    memcpy(pkt->AccessBuffer(), frameBuffer, frameLength);
    pkt->SetLength(frameLength);
    pkt->SetIndex(sequence);
    ProtoTime currentTime;
    currentTime.GetCurrentTime();
    pkt->SetTimestamp(currentTime);
    cache->EnqueuePacket(*pkt);
    return true;
}  // end Smf::CachePacket()

void Smf::AdvertiseActiveFlows()
{
    PLOG(PL_DEBUG, "Smf::AdvertiseActiveFlows() ...\n");
    // TBD - for improved controller/forward separation, this method should only use controller state with
    // "active" flows to be advertised tracked by the controller separate from forwarder mcast_fib ???

    // Updated approach (solves issue regarding not advertising flows from local, non-advertising neighbors)
    // Build an EM_ADV message for each interface in the Elastic Multicast interface group.
    // 1) Provision an EM_ADV message (will be sourced from each interface in group)
    // 2) For each active flow, determine if there's an active "best upstream relay"
    // 3) Additionally, determine if the flow has a non-advertising upstream
    // 4) If #3 only, originate advertisment for that flow
    // 5) If #2 only, forward the advertisement for that flow if pending
    // 6) If #2 and #3, examine TTL information to determine if the local node
    //    is now the "best upstream" and should originate advertisement.
    // 7) Note if the local node is the originator, then it should always forward on timeout
    // TBD - implement per-upstream advertisment validity timeouts and per-interface advertisement refresh!!!

    unsigned int currentTick = time_ticker.Update();
    // Build up EM_ADV message(s) for each interface pending EM_ADV transmission
    UINT32 buffer[1416/4];
    unsigned int bufferLen = 1416;  // TBD - get and use interface MTU information
    // Build common UDP/IP/Ethernet header for ElasticAdv messages generated
    unsigned int frameLenMax = bufferLen - 2;  // offset by 2 bytes to maintain alignment for ProtoPktIP
    UINT16* ethBuffer = ((UINT16*)buffer) + 1;  // offset for IP packet alignment
    ProtoPktETH ethPkt(ethBuffer, frameLenMax);
    //ethPkt source address will be set per-interface below
    ethPkt.SetDstAddr(ElasticAdv::ELASTIC_MAC);
    ethPkt.SetType(ProtoPktETH::IP);  // TBD - based upon IP address type
    Interface* iface;
    InterfaceList::Iterator ifacerator(iface_list);
    while (NULL != (iface = ifacerator.GetNextInterface()))
    {
        // We init our IP packet here since "reliable" interface will change buffer with
        // addition of UMP IP option header
        ProtoPktIPv4 ip4Pkt(ethPkt.AccessPayload(), frameLenMax - ethPkt.GetHeaderLength());
        ip4Pkt.SetTTL(1);
        ip4Pkt.SetProtocol(ProtoPktIP::UDP);
        //ip4Pkt source address will be set per-interface below
        ip4Pkt.SetDstAddr(ElasticAdv::ELASTIC_ADDR);
        ProtoPktUDP udpPkt(ip4Pkt.AccessPayload(), ip4Pkt.GetBufferLength() - ip4Pkt.GetHeaderLength(), false);
        udpPkt.SetSrcPort(ElasticAdv::ELASTIC_PORT);
        udpPkt.SetDstPort(ElasticAdv::ELASTIC_PORT);
        unsigned msgLenMax = udpPkt.GetBufferLength() - udpPkt.GetHeaderLength();
        char* msgBuffer = (char*)udpPkt.AccessPayload();  // note this is actually 32-bit aligned because of above offsets

        // Is this interface in an "elastic" InterfaceGroup
        // (TBD - mark interfaces with "elastic count" for more efficiency)
        Interface::AssociateList::Iterator iterator(*iface);
        Interface::Associate* assoc;
        while (NULL != (assoc = iterator.GetNextItem()))
        {
            if (assoc->GetInterfaceGroup().IsElastic())
                break;
        }
        if (NULL == assoc)
            continue; // not in an elastic mcast iface group

        // TBD 'continue' if iface isn't pending advertisement?
        MulticastFIB::Entry* fibEntry;
        MulticastFIB::EntryTable::Iterator fiberator(mcast_fib.AccessFlowTable());
        ElasticAdv adv(msgBuffer, msgLenMax, false);
        unsigned int bufferIndex = 0;
        while (NULL != (fibEntry = fiberator.GetNextEntry()))
        {
            if (GetDebugLevel() >= PL_DEBUG)
            {
                PLOG(PL_ALWAYS, "  iface:%d iterated to fibEntry ", iface->GetIndex(), fibEntry);
                fibEntry->PrintDescription();
                PLOG(PL_ALWAYS, " active:%d managed:%d\n", fibEntry->IsActive(), fibEntry->IsManaged());
            }
            if (!fibEntry->IsActive() && !fibEntry->IsManaged()) continue;

            // Send info on all flows so we can include metric info
            ProtoAddress::Type atype = fibEntry->GetAddressType();
            ProtoAddress::Type vtype = atype;
            unsigned int msgLen = ElasticAdv::ComputeLength(atype, vtype);
            if (msgLen > (msgLenMax - bufferIndex))
            {
                // Full ElasticAdv message, so go ahead and send it out iface
                // 1) send message after filling in iface source addressing
                udpPkt.SetPayloadLength(bufferIndex);
                ip4Pkt.SetPayloadLength(udpPkt.GetLength());
                ip4Pkt.SetSrcAddr(iface->GetIpAddress());
                udpPkt.FinalizeChecksum(ip4Pkt);
                ethPkt.SetSrcAddr(iface->GetInterfaceAddress());
                if (iface->UseETX())
                {
                    if (iface->SetUMPOption(ip4Pkt, false))
                    {
                        ethPkt.SetPayloadLength(ip4Pkt.GetLength());
                        // Cache the packet for possible repair if NACKed
                        //if (iface->IsReliable())
                        //{
                        //    UINT16 umpSequence = iface->GetUmpSequence();
                        //    CachePacket(*iface, umpSequence, (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
                        //}
                    }
                    else
                    {
                        ethPkt.SetPayloadLength(ip4Pkt.GetLength());
                    }
                }
                else
                {
                    ethPkt.SetPayloadLength(ip4Pkt.GetLength());
                }
                ip4Pkt.FinalizeChecksum();
                output_mechanism->SendFrame(iface->GetIndex(), (char*)ethBuffer, ethPkt.GetLength());
                iface->IncrementLocalAdvId();
                // 2) reset to beginning of 'msgBuffer' for bundled messages
                adv.InitIntoBuffer(msgBuffer, msgLenMax);
                bufferIndex = 0;
            }
            ProtoAddress advAddr;
            UINT16 advId;
            UINT8 advTTL, advHopCount;
            double advMetric = 0.0;
            MulticastFIB::UpstreamRelay* prevUpstream = fibEntry->GetCurrentUpstreamRelay();
            // Prunes idle relays and selects the best advertising path when one exists.
            MulticastFIB::UpstreamRelay* upstreamRelay = fibEntry->GetBestUpstreamRelay(currentTick);

            // Closest previous hop that has sent data but no EM_ADV.
            MulticastFIB::UpstreamRelay* sourceRelay = NULL;
            UINT8 sourceTTL = 0;
            MulticastFIB::UpstreamRelayList::Iterator uperator(fibEntry->AccessUpstreamRelayList());
            MulticastFIB::UpstreamRelay* nextRelay;
            while (NULL != (nextRelay = uperator.GetNextItem()))
            {
                if (nextRelay->IsAdvertising() || !nextRelay->HasDataTTL())
                    continue;
                if (nextRelay->Age(currentTick) >= MulticastFIB::DEFAULT_RELAY_IDLE_TIMEOUT)
                    continue;
                if ((NULL == sourceRelay) || (nextRelay->GetDataTTL() > sourceTTL))
                {
                    sourceRelay = nextRelay;
                    sourceTTL = nextRelay->GetDataTTL();
                }
            }

            // Originate when this non-router source is at least as close as
            // the best advertisement we have heard (higher or equal IP TTL).
            bool originate = false;
            if (NULL != sourceRelay)
            {
                if ((NULL == upstreamRelay) || !upstreamRelay->IsAdvertising() ||
                    (sourceTTL >= upstreamRelay->GetAdvTTL()))
                    originate = true;
            }

            if (!originate && (NULL != upstreamRelay) && upstreamRelay->IsAdvertising())
            {
                if (upstreamRelay->Age(currentTick) >= MulticastFIB::DEFAULT_RELAY_IDLE_TIMEOUT)
                    continue;  // don't advertise idle upstream
                MulticastFIB::UpstreamHistory* upstreamHistory = iface->FindUpstreamHistory(upstreamRelay->GetAddress());
                // If no upstreamHistory, this degenerates to a hop count metric ...
                double linkQuality = (NULL != upstreamHistory) ? upstreamHistory->GetLinkQuality() : 1.0;
                if (linkQuality > 0.0)
                    advMetric = 1.0 / linkQuality;
                else
                    advMetric = ElasticAdv::METRIC_MAX;
                // Received full path metric plus measured upstream link quality.
                if (advMetric < ElasticAdv::METRIC_MAX)
                    advMetric += upstreamRelay->GetAdvMetric();
                advTTL = upstreamRelay->GetAdvTTL();
                advHopCount = upstreamRelay->GetAdvHopCount();
                ASSERT(upstreamRelay->GetAdvAddr().IsValid());
                advAddr = upstreamRelay->GetAdvAddr();
                advId = upstreamRelay->GetAdvId();
            }
            else if (originate || fibEntry->IsManaged() ||
                     (fibEntry->IsActive() && (fibEntry->Age(currentTick) < MulticastFIB::DEFAULT_RELAY_IDLE_TIMEOUT)))
            {
                // Non-router source, or we are the source (advMetric stays zero).
                advTTL = (NULL != sourceRelay) ? sourceTTL : fibEntry->GetTTL();
                advHopCount = 0;
                advMetric = 0.0;
                advAddr = iface->GetIpAddress();
                advId = iface->GetLocalAdvId();
            }
            else
            {
                // Not an active flow (probably pruned its upstream relays to end up here)
                unsigned int age = fibEntry->Age(currentTick);
                if (GetDebugLevel() >= PL_DEBUG)
                    PLOG(PL_ALWAYS, "  inactive flow? actv:%d age:%lu managed:%d\n", fibEntry->IsActive(), age, fibEntry->IsManaged());
                continue;
            }
            if (advTTL >= 1)
            {
                if (advHopCount > 0)
                    advTTL -= 1;
                // else locally generated packet
                advHopCount += 1;
            }
            if (0 == advTTL) continue;  // don't advertise flows that have reached ttl limit
            const ProtoFlow::Description& flowDescription = fibEntry->GetFlowDescription();
	        adv.SetId(advId);
            adv.SetProtocol(flowDescription.GetProtocol());
            adv.SetTrafficClass(flowDescription.GetTrafficClass());
            ElasticAck::AddressType addrType;
            switch (flowDescription.GetDstLength())
            {
                case 4:
                    addrType = ElasticAck::ADDR_IPV4;
                    break;
                case 16:
                    addrType = ElasticAck::ADDR_IPV6;
                    break;
                default:
                    PLOG(PL_ERROR, "Smf::AdvertiseActiveFlows() error: invalid flow dst address\n");
                    continue;
            }
            if (flowDescription.GetSrcLength() != flowDescription.GetDstLength())
            {
                PLOG(PL_ERROR, "Smf::AdvertiseActiveFlows() error: non-matching flow dst/src address types\n");
                continue;
            }
            adv.SetDstAddr(addrType, flowDescription.GetDstPtr(), flowDescription.GetDstLength());
            adv.SetSrcAddr(addrType, flowDescription.GetSrcPtr(), flowDescription.GetSrcLength());
            adv.SetTTL(advTTL);
            adv.SetHopCount(advHopCount);
            adv.SetMetric(advMetric);
            adv.SetAdvAddr(advAddr);

            if (GetDebugLevel() >= PL_DEBUG)
            {
                PLOG(PL_DEBUG, "Smf::AdvertiseActiveFlows() sending EM_ADV adv>%s id>%hu ttl>%u hopCount>%u metric>%lf (%lf) flow>",
                        advAddr.GetHostString(), advId, advTTL, advHopCount, advMetric, adv.GetMetric());
                flowDescription.Print();
                PLOG(PL_ALWAYS, "\n");
            }

            ASSERT(msgLen == adv.GetLength());

            bufferIndex += adv.GetLength();
            // Init adv to next msgBuffer location
            adv.InitIntoBuffer(msgBuffer + bufferIndex, msgLenMax - bufferIndex);
            // Update controller if change in upstream relay for this flow
            if ((NULL != upstreamRelay) && (prevUpstream != upstreamRelay))
                mcast_controller->OnUpstreamRelayChange(flowDescription, upstreamRelay->GetAddress(), upstreamRelay->GetAdvAddr());
        }  // end while GetNextEntry()

        if (bufferIndex > 0)
        {
            // We have a pending message left to send
            // First fill in source addressing
            udpPkt.SetPayloadLength(bufferIndex);
            ip4Pkt.SetPayloadLength(udpPkt.GetLength());
            ip4Pkt.SetSrcAddr(iface->GetIpAddress());
            udpPkt.FinalizeChecksum(ip4Pkt);
            ethPkt.SetSrcAddr(iface->GetInterfaceAddress());
            if (iface->UseETX())
            {
                if (iface->SetUMPOption(ip4Pkt, false))
                {
                    ethPkt.SetPayloadLength(ip4Pkt.GetLength());
                    // Cache the packet for possible retransmission if NACKed
                    //if (iface->IsReliable())
                    //{
                    //    UINT16 umpSequence = iface->GetUmpSequence();
                    //    CachePacket(*iface, umpSequence, (char*)ethPkt.GetBuffer(), ethPkt.GetLength());
                    //}
                }
                else
                {
                    ethPkt.SetPayloadLength(ip4Pkt.GetLength());
                }
            }
            else
            {
                ethPkt.SetPayloadLength(ip4Pkt.GetLength());
            }
            ip4Pkt.FinalizeChecksum();
            output_mechanism->SendFrame(iface->GetIndex(), (char*)ethBuffer, ethPkt.GetLength());
            iface->IncrementLocalAdvId();
        }
    }  // end while GetNextInterface()

    // Mark adv_metric on current advertised entries so they aren't duplicatively advertised
    // (or ttl for local flows) -- need a better way to this state reset for multiple ifaces
    MulticastFIB::Entry* fibEntry;
    MulticastFIB::EntryTable::Iterator fiberator(mcast_fib.AccessFlowTable());
    while (NULL != (fibEntry = fiberator.GetNextEntry()))
    {
    	MulticastFIB::UpstreamRelay* upstreamRelay = fibEntry->GetCurrentUpstreamRelay();
        if (NULL != upstreamRelay)
        {
            upstreamRelay->ResetAdvertisement(); // so we don't duplicatively advertise this flow
        }
        else if (fibEntry->IsActive() && (fibEntry->Age(currentTick) < MulticastFIB::DEFAULT_RELAY_IDLE_TIMEOUT))
        {
            if (!fibEntry->IsManaged()) fibEntry->SetTTL(0);  // reset so we won't advertise again if no more packets
        }
    }
    return;
}  // end Smf::AdvertiseActiveFlows()

#endif // ELASTIC_MCAST

unsigned int Smf::GetInterfaceList(Interface& srcIface, unsigned int dstIfArray[], int dstIfArrayLength)
{
    Interface::AssociateList::Iterator iterator(srcIface);
    Interface::Associate* assoc;
    int dstCount = 0;

    while (NULL != (assoc = iterator.GetNextItem()))
    {
        if (assoc->GetInterfaceGroup().GetAdaptiveRouting())
        {
            Interface& dstIface = assoc->GetInterface();
            if (dstCount < dstIfArrayLength)
                dstIfArray[dstCount] = dstIface.GetIndex();
            dstCount++;
        }
    }
    return dstCount;
}  // end Smf::GetInterfaceList()

void Smf::SetRelayEnabled(bool state)
{
    if(state)
        PLOG(PL_DEBUG, "SMF::SetRelayEnabled(true)\n");
    else
        PLOG(PL_DEBUG, "SMF::SetRelayEnabled(false)\n");
    relay_enabled = state;
}  // end Smf::SetRelayEnabled()


void Smf::SetRelaySelected(bool state)
{
    if(state)
    {
        PLOG(PL_DEBUG, "Smf::SetRelaySelected(true)\n");
        if(delay_relay_off_timer.IsActive())
        {
            delay_relay_off_timer.Deactivate();
        }
        relay_selected=true;
    }
    else
    {
        PLOG(PL_DEBUG, "Smf::SetRelaySelected(false): ");
        if(delay_time==0)
        {
            PLOG(PL_DEBUG, "   Turning off now.\n");
            relay_selected=false;
        }
        else
        {
            if(!delay_relay_off_timer.IsActive())//timer isn't active so set correct timeout time and activate it
            {
                PLOG(PL_DEBUG, "   Turning off in %f.\n",delay_time);
                delay_relay_off_timer.SetInterval((delay_time));
                delay_relay_off_timer.SetRepeat(1);
                timer_mgr.ActivateTimer(delay_relay_off_timer);
            }
            else
            {
                PLOG(PL_DEBUG, "   Timer is active. Turning off in less than %f\n",delay_time);
                //timer is active do nothing
            }
        }
    }
    return;
}  // end Smf::SetRelaySelected()

bool Smf::OnDelayRelayOffTimeout(ProtoTimer& theTimer)
{
    PLOG(PL_DEBUG, "Smf::OnDelayRelayOffTimeout(): Turning off\n");
    if(theTimer.IsActive())
    {
        theTimer.Deactivate();
    }
    relay_selected = false;
    return true;
}

bool Smf::OnPruneTimeout(ProtoTimer& /*theTimer*/)
{
#ifdef ELASTIC_MCAST
    unsigned int currentTick = time_ticker.Update();  // ticker used for ElasticMulticast state maintenance
#endif // ELASTIC_MCAST

    ip4_seq_mgr.Prune(current_update_time, update_age_max);
    ip6_seq_mgr.Prune(current_update_time, update_age_max);
    hash_stash.Prune(current_update_time, update_age_max);

    bool outputReport = (GetDebugLevel() >= PL_INFO);

    // The SmfDuplicateTree::Prune() method removes
    // entries which are stale for more than "update_age_max"
    unsigned int flowCount = 0;
    InterfaceList::Iterator iterator(iface_list);
    Interface* nextIface;
    if (outputReport) PLOG(PL_ALWAYS, "nrlsmf report:\n");  // TBD - add date / timestamp
    while (NULL != (nextIface = iterator.GetNextItem()))
    {
        nextIface->PruneDuplicateDetector(current_update_time, update_age_max);
        flowCount += nextIface->GetFlowCount();
        if (outputReport)
        {
            PLOG(PL_ALWAYS, "  iface:%s flows:%u recv:%u mrcv:%u sent:%u retr:%u fwd:%u dups:%u asym:%u queue:%u\n",
                               nextIface->GetNameStr(),
                               nextIface->GetFlowCount(), nextIface->GetRecvCount(), nextIface->GetMcastCount(),
                               nextIface->GetSentCount(), nextIface->GetRetransmissionCount(), nextIface->GetForwardCount(),
                               nextIface->GetDuplicateCount(), nextIface->GetAsymCount(), nextIface->GetQueueLength());
        }

#ifdef ELASTIC_MCAST
        nextIface->PruneUpstreamHistory(currentTick);
#endif // ELASTIC_MCAST

    }
    // Output report
    if (outputReport)
    {
        PLOG(PL_ALWAYS, "  summary> flows:%u recv:%u mrcv:%u dups:%u asym:%u fwd:%u\n",
                flowCount, recv_count, mrcv_count,
                dups_count, asym_count, fwd_count);
    }
    current_update_time += (unsigned int)prune_timer.GetInterval();
#ifdef ELASTIC_MCAST
    mcast_fib.PruneFlowList(currentTick, mcast_controller);
    if (outputReport)
    {
        // Report some flow status information
        PLOG(PL_ALWAYS, "  Elastic Multicast flows:\n");
        MulticastFIB::Entry* fibEntry;
        MulticastFIB::EntryTable::Iterator fiberator(mcast_fib.AccessFlowTable());
        while (NULL != (fibEntry = fiberator.GetNextEntry()))
        {
            PLOG(PL_ALWAYS, "    ");
            fibEntry->GetFlowDescription().Print();
            double age = (double)fibEntry->Age(currentTick) * 1.0e-06;
            if (fibEntry->IsIdle()) age += (double)MulticastFIB::DEFAULT_FLOW_ACTIVE_TIMEOUT * 1.0e-06;
            PLOG(PL_ALWAYS, " age:%.1f", age);
            const char* status;
            if (fibEntry->IsActive())
                status = "actv";
            else if (fibEntry->IsIdle())
                status = "idle";
            else if (MulticastFIB::DENY == fibEntry->GetDefaultForwardingStatus())
                status = "DENY";
            //else if (MulticastFIB::ALLOW == fibEntry->GetDefaultForwardingStatus())
            //    status = "ALLOW";
            else
                status = "ALLOW"; //MulticastFIB::GetForwardingStatusString(fibEntry->GetDefaultForwardingStatus());
            PLOG(PL_ALWAYS, " status:%s", status);
            bool ackingStatus = fibEntry->GetAckingStatus();
            PLOG(PL_ALWAYS, " acking:%d", ackingStatus);
            if (ackingStatus)
            {
                //MulticastFIB::UpstreamRelay* upstream = fibEntry->GetBestUpstreamRelay(currentTick);
                MulticastFIB::UpstreamRelay* upstream = fibEntry->GetCurrentUpstreamRelay();
                if (NULL != upstream)
                {
                    // ETX metric
                    double etx = upstream->GetLinkQuality();
                    if (etx < 0.0)
                        etx = 1.0;
                    else
                        etx = 1.0/etx;
                    etx += upstream->GetAdvMetric();
                    PLOG(PL_ALWAYS, " upstream:%s metric:%lf hops:%u quality:%lf", upstream->GetAddress().GetHostString(), etx, (unsigned int)upstream->GetAdvHopCount(), upstream->GetLinkQuality());
                }
                else
                {
                    PLOG(PL_ALWAYS, " upstream:none");
                }
                // Iterate over matching outbound interface memberships and display next hops
                // To do this, create a FlowDescription with interface wildcarded
                const ProtoFlow::Description& fd = fibEntry->GetFlowDescription();
                ProtoAddress dstAddr, srcAddr;
                fd.GetDstAddr(dstAddr);
                fd.GetSrcAddr(srcAddr);
                ProtoFlow::Description flowDescription(dstAddr, srcAddr, fd.GetTrafficClass(), fd.GetProtocol());
                MulticastFIB::MembershipTable& membershipTable = mcast_controller->AccessMembershipTable();
                MulticastFIB::MembershipTable::Iterator iterator(membershipTable, &flowDescription);
                MulticastFIB::Membership* membership;
                PLOG(PL_ALWAYS, " downstreams:");
                bool first = true;
                while (NULL != (membership = iterator.GetNextEntry()))
                {
                    if (!membership->FlagIsSet(MulticastFIB::Membership::ELASTIC))
                        continue; // this is a locally managed membership (not forwarded)
                    if (first)
                        first = false;
                    else
                        PLOG(PL_ALWAYS, ",");
                    membership->PrintDownstreamRelayList();
                }
            }
            PLOG(PL_ALWAYS, "\n");
        }
    }
#endif // ELASTIC_MCAST
    return true;
}  // end Smf::OnPruneTimeout()

void Smf::SetSelectorList(const char* selectorMacAddrs, unsigned int numBytes)
{
    if (numBytes > SELECTOR_LIST_LEN_MAX)
    {
        PLOG(PL_ERROR, "Smf::SetSelectorList() error: excessive selector list size\n");
        numBytes = SELECTOR_LIST_LEN_MAX;
    }
    memcpy(selector_list, selectorMacAddrs, numBytes);
    selector_list_len = numBytes;
}  // end Smf::SetSelectorList()

void Smf::SetNeighborList(const char* neighborMacAddrs, unsigned int numBytes)
{
    if (numBytes > SELECTOR_LIST_LEN_MAX)
    {
        PLOG(PL_ERROR, "Smf::SetSelectorList() error: excessive selector list size\n");
        numBytes = SELECTOR_LIST_LEN_MAX;
    }
    memcpy(neighbor_list, neighborMacAddrs, numBytes);
    neighbor_list_len = numBytes;
}  // end Smf::SetNeighborList()

bool Smf::IsSelector(const ProtoAddress& macAddr) const
{
    const char *ptr = selector_list;
    const char* endPtr = selector_list + selector_list_len;
    while (ptr < endPtr)
    {
        if (!memcmp(ptr, macAddr.GetRawHostAddress(), macAddr.GetLength()))
            return true;
        ptr += macAddr.GetLength();
    }
    return false;
}  // end Smf::IsSelector()

bool Smf::IsNeighbor(const ProtoAddress& macAddr) const
{
    const char *ptr = neighbor_list;
    const char* endPtr = neighbor_list + neighbor_list_len;
    while (ptr < endPtr)
    {
        if (!memcmp(ptr, macAddr.GetRawHostAddress(), macAddr.GetLength()))
            return true;
        ptr += macAddr.GetLength();
    }
    return false;
}  // end Smf::IsNeighbor()
