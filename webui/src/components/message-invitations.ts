import { useEffect, useState } from 'react';
import type { NodeSnapshot } from '../../../contracts/typescript/node-contract-v1';

type Invitation = { endpoints: string; value: string };
// One listener per active network/address family, shared by that network's peers.
export function useMessageInvitations(peers: NodeSnapshot['peers'], busy: boolean) {
  const [incoming, setIncoming] = useState<Invitation | null>(null);
  const [listeningEndpoints, setListeningEndpoints] = useState('');
  const addresses = new Map<string, [string, string]>();
  for (const peer of peers) {
    const key = JSON.stringify([peer.network_name, peer.virtual_ipv4 ? 4 : 6]);
    if (!addresses.has(key)) addresses.set(key, [peer.network_name, peer.peer_id]);
  }
  const endpoints = JSON.stringify([...addresses.values()]);
  useEffect(() => {
    if (busy) return;
    let stopped = false;
    let online = 0;
    let expiry: number;
    const cleanup = (JSON.parse(endpoints) as [string, string][]).map(([network, peer]) => {
      let ws: WebSocket;
      let retry: number;
      function subscribe() {
        const url = new URL('/api/v1/message/inbox', location.href);
        url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        url.search = new URLSearchParams({ network, peer }).toString();
        ws = new WebSocket(url);
        let opened = false;
        ws.onopen = () => { opened = true; online++; setListeningEndpoints(endpoints); };
        ws.onmessage = ({data}) => {
          if (typeof data !== 'string') return;
          setIncoming({ endpoints, value: JSON.stringify([network, data]) });
          clearTimeout(expiry);
          expiry = window.setTimeout(() => setIncoming(null), 85000);
        };
        ws.onclose = () => {
          if (stopped) return;
          if (opened) online--;
          if (online === 0) setListeningEndpoints('');
          retry = window.setTimeout(subscribe, 5000);
        };
      }
      subscribe();
      return () => { clearTimeout(retry); ws.onopen = ws.onmessage = ws.onclose = null; ws.close(); };
    });
    return () => { stopped = true; clearTimeout(expiry); cleanup.forEach(fn => fn()); };
  }, [busy, endpoints]);
  return {
    invitation: incoming?.endpoints === endpoints ? incoming.value : '',
    listening: listeningEndpoints === endpoints && !busy,
    dismiss: () => setIncoming(null),
  };
}
