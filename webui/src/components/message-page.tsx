import { useEffect, useRef, useState } from 'react';
import type { NodeSnapshot } from '../../../contracts/typescript/node-contract-v1';
import { MessageMedia } from './message-media';
type Call = 'idle' | 'calling' | 'incoming' | 'active';
export function MessagePage({ snapshot, locale }: {
    snapshot: NodeSnapshot;
    locale: Locale;
}) {
    const zh = locale === 'zh-CN';
    const t = (cn: string, en: string) => zh ? cn : en;
    const targets = snapshot.peers.filter(p => p.online && snapshot.networks.some(n => n.name === p.network_name && n.status === 'online'));
    const [choice, select] = useState('');
    const [connected, connect] = useState(false);
    const key = (p: typeof targets[number]) => JSON.stringify([p.network_name, p.peer_id]);
    const target = targets.find(p => key(p) === choice) ?? (connected ? undefined : targets[0]);
    const name = target?.network_name, peer = target?.peer_id;
    const [ready, setReady] = useState(false), [error, fail] = useState(''), [text, edit] = useState('');
    const [history, log] = useState<{
        self: boolean;
        text: string;
    }[]>([]);
    const [call, setCall] = useState<Call>('idle');
    const state = useRef<Call>('idle');
    const [sharing, share] = useState(false);
    const [image, show] = useState('');
    const channel = useRef<WebSocket | null>(null), media = useRef<MessageMedia | null>(null);
    function transition(next: Call) { state.current = next; setCall(next); }
    function end() { media.current?.stop(); media.current = null; transition('idle'); share(false); show(''); }
    function send(kind: number, bytes = new Uint8Array(0) as Uint8Array) { const socket = channel.current; if (socket?.readyState !== WebSocket.OPEN || (kind >= 6 && socket.bufferedAmount > 256 * 1024))
        return; const msg = new Uint8Array(1 + bytes.length); msg[0] = kind; msg.set(bytes, 1); socket.send(msg); }
    function append(self: boolean, message: string) { log(prev => [...prev.slice(-199), { self, text: message }]); }
    useEffect(() => {
        if (!connected)
            return;
        if (!name || !peer) {
            connect(false);
            return;
        }
        const url = new URL('/api/v1/message/session', location.href);
        url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
        url.search = new URLSearchParams({ network: name, peer }).toString();
        const socket = new WebSocket(url);
        channel.current = socket;
        socket.binaryType = 'arraybuffer';
        socket.onmessage = e => {
            if (e.data === 'ready') {
                setReady(true);
                return;
            }
            if (!(e.data instanceof ArrayBuffer))
                return;
            const frame = new Uint8Array(e.data), data = frame.subarray(1);
            switch (frame[0]) {
                case 1:
                    append(false, new TextDecoder().decode(data));
                    break;
                case 2:
                    if (state.current === 'idle')
                        transition('incoming');
                    else if (state.current === 'calling') {
                        transition('active');
                        send(3);
                    }
                    break;
                case 3:
                    if (state.current === 'calling')
                        transition('active');
                    break;
                case 4:
                    end();
                    break;
                case 5:
                    show('');
                    break;
                case 6:
                    if (state.current === 'active')
                        media.current?.play(data);
                    break;
                case 7:
                    if (state.current === 'active') {
                        let binary = '';
                        for (const byte of data)
                            binary += String.fromCharCode(byte);
                        show(`data:image/jpeg;base64,${btoa(binary)}`);
                    }
                    break;
            }
        };
        socket.onclose = () => { setReady(false); end(); connect(false); fail(zh ? '会话已关闭。请确认双方已选择彼此，且网络在线。' : 'Session closed. Check that both peers selected one another and remain online.'); };
        return () => { socket.onmessage = null; socket.onclose = null; channel.current = null; socket.close(); end(); setReady(false); };
    }, [connected, name, peer, zh]);
    async function voice(accept: boolean) {
        if (media.current)
            return;
        const devices = new MessageMedia((kind, bytes) => { if (state.current === 'active')
            send(kind, bytes); });
        media.current = devices;
        try {
            await devices.microphone();
            if (media.current !== devices)
                return;
            transition(accept ? 'active' : 'calling');
            send(accept ? 3 : 2);
        }
        catch (e) {
            if (media.current === devices) {
                send(4);
                end();
                fail(String(e));
            }
        }
    }
    return <section className="surface-card message-page">
    <label className="form-field">{t('网络成员', 'Network peer')}<select disabled={connected} value={target ? key(target) : ''} onChange={e => { select(e.target.value); log([]); edit(''); fail(''); }}>{targets.map(p => <option key={key(p)} value={key(p)}>{p.network_name} · {p.virtual_ipv4 ?? p.virtual_ipv6} · {p.peer_id.slice(0, 10)}</option>)}</select></label>
    <p>{t('双方在同一网络选择彼此并打开会话，即可开始聊天。', 'Both members select one another and open a conversation on the same network.')}</p>
    <button disabled={!target && !connected} onClick={() => { fail(''); if (!connected && target) {
        select(key(target));
        log([]);
    } connect(!connected); }}>{connected ? t('关闭会话', 'Close conversation') : t('打开会话', 'Open conversation')}</button>
    <span role="status">{ready ? t('已连接', 'Connected') : connected ? t('等待对方加入…', 'Waiting for peer…') : ''}</span>
    {error && <p role="alert">{error}</p>}
    <div role="log" className="message-history">{history.map((m, i) => <p key={i}><strong>{m.self ? t('我', 'Me') : t('对方', 'Peer')}</strong> {m.text}</p>)}</div>
    <form onSubmit={e => { e.preventDefault(); const bytes = new TextEncoder().encode(text); if (!ready || !text.trim() || bytes.length > 4096)
        return; send(1, bytes); append(true, text); edit(''); }}><label className="form-field">{t('消息', 'Message')}<input disabled={!ready} maxLength={4096} value={text} onChange={e => edit(e.target.value)}/></label><button disabled={!ready || !text.trim() || new TextEncoder().encode(text).length > 4096}>{t('发送', 'Send')}</button></form>
    {ready && <div className="message-controls">
      {call === 'idle' && <button disabled={!navigator.mediaDevices?.getUserMedia} onClick={() => void voice(false)}>{t('语音呼叫', 'Voice call')}</button>}
      {call === 'calling' && <span>{t('等待接听…', 'Ringing…')}</span>}
      {call === 'incoming' && <button onClick={() => void voice(true)}>{t('接听来电', 'Answer call')}</button>}
      {call !== 'idle' && <button onClick={() => { send(4); end(); }}>{t('挂断', 'Hang up')}</button>}
      {call === 'active' && <button disabled={!navigator.mediaDevices?.getDisplayMedia} onClick={async () => { const devices = media.current; if (!devices)
            return; if (sharing) {
            devices.stopShare();
            share(false);
            send(5);
            return;
        } share(true); try {
            await devices.share(() => { share(false); send(5); });
        }
        catch (e) {
            devices.stopShare();
            share(false);
            fail(String(e));
        } }}>{sharing ? t('停止共享', 'Stop sharing') : t('共享屏幕', 'Share screen')}</button>}
    </div>}
    {image && <img className="message-screen" src={image} alt={t('对方共享的屏幕', 'Shared screen')}/>}
  </section>;
}
