// Transports with one shape: exchange(cla, ins, p1, p2, data) -> { data, sw }.
// * SpeculosTransport: Speculos APDU TCP port (length-prefixed), as ecml-signer js/lib/ledger.js.
// * HidTransport: a USB device (@ledgerhq/hw-transport-node-hid, optional dependency).
// * SpeculosButtons: drives the review screens through the Speculos REST API.
import net from 'node:net';

export class SpeculosTransport {
  constructor(socket) {
    this.socket = socket;
    this.queue = [];
    this.buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      while (this.buf.length >= 4) {
        const len = this.buf.readUInt32BE(0);
        if (this.buf.length < 4 + len + 2) break; // Speculos: u32 len || data || SW
        const body = this.buf.subarray(4, 4 + len + 2);
        this.buf = this.buf.subarray(4 + len + 2);
        this.queue.shift()?.resolve(body);
      }
    });
    socket.on('error', (e) => this.queue.shift()?.reject(e));
  }

  static async open(hostPort = '127.0.0.1:9999') {
    const [host, port] = hostPort.split(':');
    const socket = await new Promise((resolve, reject) => {
      const s = net.createConnection({ host, port: Number(port) }, () => resolve(s));
      s.on('error', reject);
    });
    return new SpeculosTransport(socket);
  }

  async exchange(cla, ins, p1, p2, data = new Uint8Array(0)) {
    if (data.length > 255) throw new Error('APDU data > 255 bytes');
    const apdu = Buffer.concat([Buffer.from([cla, ins, p1, p2, data.length]), Buffer.from(data)]);
    const len = Buffer.alloc(4);
    len.writeUInt32BE(apdu.length);
    const r = await new Promise((resolve, reject) => {
      this.queue.push({ resolve, reject });
      this.socket.write(Buffer.concat([len, apdu]));
    });
    return { data: new Uint8Array(r.subarray(0, r.length - 2)), sw: r.readUInt16BE(r.length - 2) };
  }

  async close() {
    this.socket.destroy();
  }
}

export class HidTransport {
  static async open() {
    // No `.js` here: since 6.33 the package's exports map ("./lib/*": "./lib/*.js") appends it,
    // so an explicit extension resolves to `TransportNodeHid.js.js`. The CJS build is used on
    // purpose: the ESM one (lib-es) has extensionless relative imports Node cannot resolve.
    const mod = await import('@ledgerhq/hw-transport-node-hid/lib/TransportNodeHid');
    const Transport = mod.default.default ?? mod.default;
    // create() waits forever when nothing is listed; fail fast instead. On Linux the library
    // only accepts USB interface 0, which disappears when a libusb tool (e.g. the app loader in
    // the Ledger Docker container) detaches usbhid from it: replug the device to get it back.
    if ((await Transport.list()).length === 0) {
      throw new Error(
        'No Ledger HID device found. Plug it in and open the app; if it is plugged in, unplug and replug it ' +
          '(the usbhid driver may have been detached from USB interface 0 by the app loader).',
      );
    }
    const t = new HidTransport();
    t.t = await Transport.create();
    return t;
  }
  async exchange(cla, ins, p1, p2, data = new Uint8Array(0)) {
    const r = await this.t.exchange(Buffer.concat([Buffer.from([cla, ins, p1, p2, data.length]), Buffer.from(data)]));
    return { data: new Uint8Array(r.subarray(0, r.length - 2)), sw: r.readUInt16BE(r.length - 2) };
  }
  async close() {
    await this.t.close();
  }
}

/**
 * Approves or rejects the review on a button device (Nano S+ / X) through the
 * Speculos REST API: walks right until the approve (or reject) screen, then
 * presses both buttons. The screen texts follow the SDK review use cases.
 */
export class SpeculosButtons {
  constructor(api = 'http://127.0.0.1:5000') {
    this.api = api;
  }
  async post(path, body) {
    await fetch(this.api + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  }
  async screen() {
    const r = await fetch(this.api + '/events?currentscreenonly=true');
    const j = await r.json();
    return (j.events ?? []).map((e) => e.text).join(' ').toLowerCase();
  }
  /**
   * Walks the review (as hybrid-signer tools/speculos/smoke.py) and approves or rejects it.
   * Waits for the first review screen before pressing anything, so a stale screen of the
   * previous review is never taken for this one. `choice` answers the SHRINCS keygen
   * question that follows "Create key?" for a stateful slot: 'stateful' ("Allow, key is
   * new", the default) or 'stateless' ("Stateless only").
   */
  async resolve(approve, { choice = 'stateful', maxScreens = 120, delay = 300 } = {}) {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const CHOICE = /^(allow one-time|stateless only|allow, key is new)/;
    let t = '';
    for (let i = 0; i < 100 && !/^(review|blind signing ahead|create|replace)/.test(t); i++) {
      await sleep(200);
      t = await this.screen();
    }
    const press = async (b) => {
      await this.post(`/button/${b}`, { action: 'press-and-release' });
      await sleep(delay);
      t = await this.screen();
    };
    for (let i = 0; i < maxScreens; i++) {
      if (t.startsWith('blind signing ahead')) {
        await press('both'); // the warning before the review: accept the risk, open the review
        continue;
      }
      if (approve && t.startsWith('stateless only')) {
        if (choice === 'stateless') return press('both');
        await press('right');
        continue;
      }
      if (approve && t.startsWith('allow, key is new')) {
        if (choice !== 'stateless') return press('both');
        await press('right');
        continue;
      }
      const isApprove = t.includes('accept risk') || /^(sign transaction|create key|hold to sign|replace key|confirm|approve)/.test(t);
      if (approve ? isApprove : t.startsWith('reject')) {
        await press('both');
        if (approve && CHOICE.test(t)) continue; // a question follows the approval
        return;
      }
      await press('right');
    }
    throw new Error('review: approve/reject screen not found');
  }
}
