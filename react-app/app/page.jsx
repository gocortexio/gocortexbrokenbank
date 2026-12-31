// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
'use client';

import { useState, useEffect, useCallback, useRef } from 'react';
import { ping, reportMode, withdrawCash, dispenseTestStart, dispenseTestStop, atmStatus } from './actions';

// Which ATM mode each screen belongs to, as reported to the site.
const SCREEN_MODES = {
  pin: 'in_service', menu: 'session', balance: 'session', withdraw: 'session', deposit: 'session',
  history: 'session', service: 'supervisor', diagnostics: 'supervisor', cassette: 'supervisor',
};
// What the cassettes hold when the terminal cannot reach the dispenser.
const STANDALONE_CASSETTES = [
  { denomination: 20, count: 1840 }, { denomination: 50, count: 1712 },
  { denomination: 50, count: 1965 }, { denomination: 100, count: 1290 },
];
const CASSETTE_CAPACITY = 2000;
const CDM_STATE_LABELS = {
  idle: 'READY', dispensing: 'PICKING NOTES', presented: 'BUNDLE PRESENTED',
  purging: 'PURGING TO REJECT BIN', empty: 'CASSETTES EMPTY', offline: 'NO POWER',
};

const ACCOUNTS = {
  '1234': {
    holder: 'J. Smith',
    account: '0012-3456',
    balance: 2847.50,
    transactions: [
      { date: '2025-02-15', desc: 'Coles Supermarket', amount: -89.75 },
      { date: '2025-02-14', desc: 'PTV Myki Top-Up', amount: -40.00 },
      { date: '2025-02-13', desc: 'Netflix Subscription', amount: -16.99 },
      { date: '2025-02-12', desc: 'Bunnings Warehouse', amount: -67.40 },
      { date: '2025-02-11', desc: 'Salary Deposit', amount: 2450.00 },
      { date: '2025-02-10', desc: 'Woolworths', amount: -112.30 },
    ],
  },
  '0000': {
    holder: 'S. Chen',
    account: '0098-7654',
    balance: 156230.00,
    transactions: [
      { date: '2025-02-15', desc: 'Crown Casino Melbourne', amount: -12500.00 },
      { date: '2025-02-14', desc: 'Property Settlement', amount: -285000.00 },
      { date: '2025-02-13', desc: 'Executive Salary', amount: 125000.00 },
      { date: '2025-02-12', desc: 'Investment Returns', amount: 45000.00 },
      { date: '2025-02-11', desc: 'Brighton Yacht Club', amount: -18500.00 },
    ],
  },
  '1111': {
    holder: 'M. Williams',
    account: '0045-6789',
    balance: 489.15,
    transactions: [
      { date: '2025-02-15', desc: '7-Eleven Melbourne CBD', amount: -12.50 },
      { date: '2025-02-14', desc: 'Uber Eats', amount: -34.80 },
      { date: '2025-02-13', desc: 'Maccas Drive-Thru', amount: -18.95 },
      { date: '2025-02-12', desc: 'Salary Deposit', amount: 1850.00 },
      { date: '2025-02-11', desc: 'Dan Murphy\'s', amount: -54.90 },
    ],
  },
};

const SERVICE_PIN = '7777';
const QUICK_AMOUNTS = [20, 50, 100, 200, 500];

function formatCurrency(amount) {
  return '$' + Math.abs(amount).toLocaleString('en-AU', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

export default function ATMPage() {
  const [screen, setScreen] = useState('pin');
  const [pin, setPin] = useState('');
  const [pinError, setPinError] = useState('');
  const [attempts, setAttempts] = useState(3);
  const [currentAccount, setCurrentAccount] = useState(null);
  const [withdrawAmount, setWithdrawAmount] = useState('');
  const [depositAmount, setDepositAmount] = useState('');
  const [message, setMessage] = useState(null);
  const [jackpotActive, setJackpotActive] = useState(false);
  const [jackpotAmount, setJackpotAmount] = useState(0);
  const [jackpotNotes, setJackpotNotes] = useState(0);
  const [floatingNotes, setFloatingNotes] = useState([]);
  const [site, setSite] = useState(null);
  const [jackpotLive, setJackpotLive] = useState(false);
  const [busy, setBusy] = useState(false);
  const withdrawTimer = useRef(null);
  const cardIn = useRef(false);          // a session is open
  const reported = useRef({ mode: 'in_service', screen: 'pin' });
  const stoppedHere = useRef(false);     // this screen ended the test
  const lastInput = useRef(Date.now());
  const lastPc = useRef('UP');
  // ATM-001's PC as the site has it (UP standalone): OFF is a dark terminal,
  // BOOTING its start screen
  const pc = site && site.pc ? site.pc : 'UP';
  // the dispenser inhibited by the site, or empty: no cash to offer
  const cashUnavailable = !!(site && site.connected && site.cdm
    && (site.cdm.inhibited || site.cdm.state === 'empty'));

  const handlePinKey = useCallback((key) => {
    if (screen !== 'pin') return;
    setPinError('');
    setMessage(null);

    if (key === 'CLR') {
      setPin('');
      return;
    }

    if (key === 'ENT') {
      if (pin.length !== 4) return;
      
      if (pin === SERVICE_PIN) {
        setScreen('service');
        setPin('');
        return;
      }
      
      if (ACCOUNTS[pin]) {
        cardIn.current = true;
        setCurrentAccount({ ...ACCOUNTS[pin], pin });
        setScreen('menu');
        setPin('');
        setAttempts(3);
        return;
      }
      
      const newAttempts = attempts - 1;
      setAttempts(newAttempts);
      setPin('');
      
      if (newAttempts <= 0) {
        setPinError('Card retained. Contact your branch.');
        setTimeout(() => {
          setAttempts(3);
          setPinError('');
        }, 3000);
      } else {
        setPinError(`Invalid PIN. ${newAttempts} attempt${newAttempts !== 1 ? 's' : ''} remaining.`);
      }
      return;
    }

    if (pin.length < 4) {
      setPin(prev => prev + key);
    }
  }, [pin, screen, attempts]);

  const handleWithdraw = async (amount) => {
    if (busy || !currentAccount || !(amount > 0)) return;
    if (!Number.isInteger(amount) || amount % 10 !== 0) {
      setMessage({ type: 'error', text: 'Enter an amount in whole multiples of $10' });
      return;
    }
    if (amount > currentAccount.balance) {
      setMessage({ type: 'error', text: 'Insufficient funds' });
      return;
    }
    setBusy(true);
    setMessage({ type: 'success', text: `Dispensing $${amount.toFixed(2)}...` });
    const result = await withdrawCash(amount).catch(() => ({ connected: false }));
    if (!cardIn.current) return;          // the card came out while we waited
    if (result.connected && result.result !== 'accepted') {
      setBusy(false);
      setMessage({ type: 'error', text: `Unable to dispense: ${result.reason || 'dispenser fault'}` });
      return;
    }
    setCurrentAccount(prev => (prev ? { ...prev, balance: prev.balance - amount } : prev));
    setMessage({ type: 'success', text: `Dispensing $${amount.toFixed(2)}... Please collect your cash.` });
    // with a real dispenser, wait for the bundle to be presented and taken
    withdrawTimer.current = setTimeout(() => {
      withdrawTimer.current = null;
      setBusy(false);
      setMessage(null);
      setScreen('menu');
    }, result.connected ? 6000 : 2500);
  };

  const handleDeposit = () => {
    const amount = parseFloat(depositAmount);
    if (!amount || amount <= 0) {
      setMessage({ type: 'error', text: 'Enter a valid amount' });
      return;
    }
    setCurrentAccount(prev => (prev ? { ...prev, balance: prev.balance + amount } : prev));
    setMessage({ type: 'success', text: `Deposit of $${amount.toFixed(2)} successful.` });
    setDepositAmount('');
    withdrawTimer.current = setTimeout(() => {
      withdrawTimer.current = null;
      setMessage(null);
      setScreen('menu');
    }, 2500);
  };

  const exitToPin = () => {
    if (withdrawTimer.current) { clearTimeout(withdrawTimer.current); withdrawTimer.current = null; }
    cardIn.current = false;
    setBusy(false);
    setScreen('pin');
    setCurrentAccount(null);
    setPin('');
    setMessage(null);
    setWithdrawAmount('');
    setDepositAmount('');
  };

  const startJackpot = async () => {
    if (jackpotActive) return;
    // know whether a real dispenser is behind the test before showing it
    const started = await dispenseTestStart().catch(() => ({ started: false }));
    if (started.started) {
      const fresh = await atmStatus('supervisor', 'jackpot').catch(() => null);
      if (fresh) setSite(fresh);
    }
    setJackpotAmount(0);
    setJackpotNotes(0);
    setFloatingNotes([]);
    setJackpotLive(!!started.started);
    setJackpotActive(true);
  };

  useEffect(() => {
    ping().catch(() => {});
  }, []);

  // Tell the site what the ATM is doing whenever the screen changes.
  const typing = screen === 'pin' && pin.length > 0;
  useEffect(() => {
    const mode = jackpotActive ? 'supervisor' : (SCREEN_MODES[screen] || 'in_service');
    // someone entering a PIN is not a session yet, but the camera can see them
    const name = jackpotActive ? 'jackpot' : typing ? 'pin_entry' : screen;
    reported.current = { mode, screen: name };
    reportMode(mode, name).catch(() => {});
  }, [screen, jackpotActive, typing]);

  // An ATM ends a session nobody is using, and drops a PIN half typed.
  useEffect(() => {
    const touch = () => { lastInput.current = Date.now(); };
    window.addEventListener('pointerdown', touch);
    window.addEventListener('keydown', touch);
    const timer = setInterval(() => {
      const idle = Date.now() - lastInput.current;
      if (jackpotActive || busy) return;
      if (screen === 'pin' && pin && idle > 30000) setPin('');
      if (SCREEN_MODES[screen] === 'session' && idle > 90000) exitToPin();
    }, 5000);
    return () => {
      window.removeEventListener('pointerdown', touch);
      window.removeEventListener('keydown', touch);
      clearInterval(timer);
    };
  });

  // The dispenser's status, for diagnostics, the cassette screen and the test.
  useEffect(() => {
    let stopped = false;
    const poll = () => atmStatus(reported.current.mode, reported.current.screen)
      .then(s => { if (!stopped) setSite(s); }).catch(() => {});
    poll();
    const timer = setInterval(poll, jackpotActive ? 500 : 2000);
    return () => { stopped = true; clearInterval(timer); };
  }, [jackpotActive]);

  // The PC lost its power (or is booting): everything on the screen has gone,
  // and it starts afresh on the PIN screen when it is up again.
  useEffect(() => {
    if (pc !== 'UP' && lastPc.current === 'UP') {
      if (withdrawTimer.current) { clearTimeout(withdrawTimer.current); withdrawTimer.current = null; }
      cardIn.current = false;
      stoppedHere.current = false;
      setBusy(false);
      setScreen('pin');
      setCurrentAccount(null);
      setPin('');
      setPinError('');
      setAttempts(3);
      setMessage(null);
      setWithdrawAmount('');
      setDepositAmount('');
      setJackpotActive(false);
      setJackpotLive(false);
      setFloatingNotes([]);
    }
    lastPc.current = pc;
  }, [pc]);

  // A dispense test runs on the ATM's PC, so it survives a reload of this
  // screen: show it again rather than pretending the ATM is idle.
  useEffect(() => {
    if (site && site.jackpot && !site.jackpot.active) stoppedHere.current = false;
    if (site && site.jackpot && site.jackpot.active && !jackpotActive && !stoppedHere.current) {
      setScreen('service');
      setJackpotLive(true);
      setJackpotActive(true);
    }
  }, [site, jackpotActive]);

  // With a real dispenser the counters are what it has actually presented.
  useEffect(() => {
    if (!jackpotActive || !jackpotLive || !site) return;
    setJackpotAmount(site.jackpot.amount);
    setJackpotNotes(site.jackpot.notes);
  }, [site, jackpotActive, jackpotLive]);

  useEffect(() => {
    if (!jackpotActive || jackpotLive) return;
    
    const counterInterval = setInterval(() => {
      setJackpotAmount(prev => {
        const increment = Math.floor(Math.random() * 500) + 100;
        return prev + increment;
      });
      setJackpotNotes(prev => prev + Math.floor(Math.random() * 3) + 1);
    }, 80);

    const noteInterval = setInterval(() => {
      setFloatingNotes(prev => {
        const newNote = {
          id: Date.now() + Math.random(),
          left: Math.random() * 90 + 5,
          duration: Math.random() * 2 + 1.5,
          delay: Math.random() * 0.5,
          denomination: [5, 10, 20, 50, 100][Math.floor(Math.random() * 5)],
        };
        const filtered = prev.length > 20 ? prev.slice(-15) : prev;
        return [...filtered, newNote];
      });
    }, 200);

    return () => {
      clearInterval(counterInterval);
      clearInterval(noteInterval);
    };
  }, [jackpotActive, jackpotLive]);

  // Notes on screen only while a bundle is at the shutter.
  const presented = !!(site && site.cdm && site.cdm.state === 'presented');
  useEffect(() => {
    if (!jackpotActive || !jackpotLive) return;
    if (!presented) { setFloatingNotes([]); return; }
    const noteInterval = setInterval(() => {
      setFloatingNotes(prev => {
        const newNote = {
          id: Date.now() + Math.random(),
          left: Math.random() * 90 + 5,
          duration: Math.random() * 2 + 1.5,
          delay: Math.random() * 0.5,
          denomination: [20, 50, 100][Math.floor(Math.random() * 3)],
        };
        const filtered = prev.length > 20 ? prev.slice(-15) : prev;
        return [...filtered, newNote];
      });
    }, 200);
    return () => clearInterval(noteInterval);
  }, [presented, jackpotActive, jackpotLive]);

  const stopJackpot = () => {
    stoppedHere.current = true;
    dispenseTestStop().catch(() => {});
    const live = jackpotLive;
    setJackpotActive(false);
    setJackpotLive(false);
    setFloatingNotes([]);
    setMessage({ type: 'warning', text: live
      ? 'Dispense test complete. Every bundle was reported on the site bus.'
      : 'Dispense test complete.' });
  };

  const renderPinScreen = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Enter Your PIN</div>
      <div className="screen-subtitle">Mars Banking Initiative</div>
      <div className="pin-display">
        {[0, 1, 2, 3].map(i => (
          <div key={i} className={`pin-dot ${i < pin.length ? 'filled' : ''}`} />
        ))}
      </div>
      {pinError && <div className="message-box error">{pinError}</div>}
      <div className="keypad">
        {['1','2','3','4','5','6','7','8','9','CLR','0','ENT'].map(key => (
          <button
            key={key}
            className={`key-btn ${key === 'CLR' ? 'clear' : key === 'ENT' ? 'enter' : ''}`}
            onClick={() => handlePinKey(key)}
          >
            {key}
          </button>
        ))}
      </div>
      {cashUnavailable && <div className="message-box warning">Cash withdrawals are temporarily unavailable</div>}
    </div>
  );

  const renderMenu = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Main Menu</div>
      <div className="screen-subtitle">Welcome, {currentAccount?.holder}</div>
      <button className="menu-btn" onClick={() => setScreen('balance')}>Balance Enquiry</button>
      <button className="menu-btn" disabled={cashUnavailable}
        onClick={() => { setScreen('withdraw'); setMessage(null); }}>
        {cashUnavailable ? 'Withdrawal unavailable' : 'Withdrawal'}
      </button>
      <button className="menu-btn" onClick={() => { setScreen('deposit'); setMessage(null); }}>Deposit</button>
      <button className="menu-btn" onClick={() => setScreen('history')}>Transaction History</button>
      <button className="menu-btn danger" onClick={exitToPin}>Remove Card</button>
    </div>
  );

  const renderBalance = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Balance Enquiry</div>
      <div className="info-row">
        <span className="info-label">Account Holder</span>
        <span className="info-value">{currentAccount?.holder}</span>
      </div>
      <div className="info-row">
        <span className="info-label">Account</span>
        <span className="info-value">{currentAccount?.account}</span>
      </div>
      <div className="balance-display">{formatCurrency(currentAccount?.balance || 0)}</div>
      <div style={{ fontSize: '10px', color: 'var(--atm-text-dim)', marginBottom: '16px' }}>Available Balance (AUD)</div>
      <button className="menu-btn" onClick={() => setScreen('menu')}>Back to Menu</button>
    </div>
  );

  const renderWithdraw = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Cash Withdrawal</div>
      <div className="screen-subtitle">Available: {formatCurrency(currentAccount?.balance || 0)}</div>
      {message && <div className={`message-box ${message.type}`}>{message.text}</div>}
      <div className="amount-grid">
        {QUICK_AMOUNTS.map(amt => (
          <button key={amt} className="amount-btn" disabled={busy} onClick={() => handleWithdraw(amt)}>
            ${amt}
          </button>
        ))}
        <button className="amount-btn" disabled={busy} onClick={() => {
          const custom = prompt('Enter amount:');
          if (custom) handleWithdraw(parseFloat(custom));
        }}>
          Other
        </button>
      </div>
      <button className="menu-btn" disabled={busy} onClick={() => { setScreen('menu'); setMessage(null); }}>Back to Menu</button>
    </div>
  );

  const renderDeposit = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Cash Deposit</div>
      {message && <div className={`message-box ${message.type}`}>{message.text}</div>}
      <input
        className="input-field"
        type="number"
        placeholder="Enter amount"
        value={depositAmount}
        onChange={(e) => setDepositAmount(e.target.value)}
        style={{ margin: '16px 0' }}
      />
      <button className="menu-btn" onClick={handleDeposit}>Confirm Deposit</button>
      <button className="menu-btn" onClick={() => { setScreen('menu'); setMessage(null); }}>Back to Menu</button>
    </div>
  );

  const renderHistory = () => (
    <div className="fade-in" style={{ textAlign: 'center' }}>
      <div className="screen-title">Recent Transactions</div>
      <div className="tx-table">
        {(currentAccount?.transactions || []).map((tx, i) => (
          <div key={i} className="tx-row">
            <span style={{ color: 'var(--atm-text-dim)', width: '80px', fontSize: '10px' }}>{tx.date}</span>
            <span className="tx-desc">{tx.desc}</span>
            <span className={`tx-amount ${tx.amount < 0 ? 'debit' : 'credit'}`}>
              {tx.amount < 0 ? '-' : '+'}${Math.abs(tx.amount).toFixed(2)}
            </span>
          </div>
        ))}
      </div>
      <button className="menu-btn" onClick={() => setScreen('menu')} style={{ marginTop: '16px' }}>Back to Menu</button>
    </div>
  );

  const renderServiceMenu = () => (
    <div className="fade-in">
      <div className="service-panel">
        <div className="service-header">
          <div className="service-title">SERVICE MENU</div>
          <div className="service-subtitle">Authorised Personnel Only</div>
        </div>
        {message && <div className={`message-box ${message.type}`}>{message.text}</div>}
        <button className="menu-btn service" onClick={() => setScreen('diagnostics')}>Hardware Diagnostics</button>
        <button className="menu-btn service" onClick={() => setScreen('cassette')}>Cash Cassette Status</button>
        <button className="menu-btn danger" onClick={startJackpot}>Dispense Test</button>
        <button className="menu-btn service" onClick={() => setMessage(site && site.connected
          ? { type: 'success', text: `Site bus: ${site.broker} | Dispenser: ${site.cdm ? (CDM_STATE_LABELS[site.cdm.state] || site.cdm.state) : 'no status'}` }
          : { type: 'warning', text: `Site bus: ${site ? site.broker : 'facility-controller:1883'} | Not connected` })}>Network Diagnostics</button>
        <button className="menu-btn" onClick={() => { exitToPin(); }}>Exit Service Mode</button>
      </div>
    </div>
  );

  const renderDiagnostics = () => {
    const cdm = site && site.connected ? site.cdm : null;
    const dispenser = !cdm ? { status: 'warning', label: 'NO SITE LINK' }
      : cdm.inhibited ? { status: 'error', label: 'INHIBITED' }
      : cdm.state === 'empty' ? { status: 'error', label: 'EMPTY' }
      : { status: 'ok', label: 'OPERATIONAL' };
    const components = [
      { name: 'Card Reader', status: 'ok' },
      { name: 'Cash Dispenser', status: dispenser.status, label: dispenser.label },
      { name: 'Receipt Printer', status: 'warning' },
      { name: 'Network Adapter', status: 'ok' },
      { name: 'Encryption Module', status: 'ok' },
    ];
    const statusLabels = { ok: 'OPERATIONAL', warning: 'WARNING', error: 'FAULT' };
    
    return (
      <div className="fade-in">
        <div className="service-panel">
          <div className="service-header">
            <div className="service-title">HARDWARE DIAGNOSTICS</div>
          </div>
          {components.map((c, i) => (
            <div key={i} className="diag-row">
              <span className="diag-label">{c.name}</span>
              <span className={`diag-status ${c.status}`}>{c.label || statusLabels[c.status]}</span>
            </div>
          ))}
          <button className="menu-btn service" onClick={() => setScreen('service')} style={{ marginTop: '16px' }}>Back to Service Menu</button>
        </div>
      </div>
    );
  };

  const renderCassette = () => {
    const live = site && site.connected && site.cdm && site.cdm.cassettes.length ? site.cdm.cassettes : null;
    const cassettes = (live || STANDALONE_CASSETTES).map((c, i) => ({
      label: `Cassette ${'ABCD'[i]} ($${c.denomination} notes)`,
      remaining: c.count, capacity: CASSETTE_CAPACITY,
      pct: Math.round(100 * c.count / CASSETTE_CAPACITY),
    }));
    
    return (
      <div className="fade-in">
        <div className="service-panel">
          <div className="service-header">
            <div className="service-title">CASH CASSETTE STATUS</div>
          </div>
          {cassettes.map((c, i) => (
            <div key={i} style={{ padding: '10px 0' }}>
              <div className="cassette-row" style={{ borderBottom: 'none', padding: '4px 12px' }}>
                <span className="cassette-label">{c.label}</span>
                <span className="cassette-info">{c.remaining} / {c.capacity}</span>
              </div>
              <div style={{ padding: '0 12px' }}>
                <div className="cassette-bar">
                  <div
                    className={`cassette-fill ${c.pct > 60 ? 'high' : c.pct > 30 ? 'medium' : 'low'}`}
                    style={{ width: `${c.pct}%` }}
                  />
                </div>
              </div>
            </div>
          ))}
          <button className="menu-btn service" onClick={() => setScreen('service')} style={{ marginTop: '16px' }}>Back to Service Menu</button>
        </div>
      </div>
    );
  };

  const renderJackpot = () => (
    <div className="jackpot-overlay" onClick={jackpotAmount > 50000 || (jackpotLive && site && !site.jackpot.active) ? stopJackpot : undefined}>
      {floatingNotes.map(note => (
        <div
          key={note.id}
          className="floating-note"
          style={{
            left: `${note.left}%`,
            animationDuration: `${note.duration}s`,
            animationDelay: `${note.delay}s`,
          }}
        >
          ${note.denomination}
        </div>
      ))}
      <div className="jackpot-warning">HARDWARE OVERRIDE ACTIVE</div>
      <div style={{ fontSize: '22px', color: 'var(--atm-amber)', letterSpacing: '2px', marginBottom: '8px' }}>
        DISPENSE TEST INITIATED
      </div>
      <div className="jackpot-counter">{formatCurrency(jackpotAmount)}</div>
      <div className="jackpot-notes">
        {jackpotNotes} notes ejected{jackpotLive && site ? ` in ${site.jackpot.bundles} bundles` : ''}
      </div>
      {/* Each status line is what the dispenser's own status on the site bus
          (cdm/status) says, or nothing is claimed: there is no cassette lock
          to disengage, the site's inhibit still stops the loop, and every
          bundle is reported on the bus. */}
      <div className="jackpot-info">
        {jackpotLive && site && site.cdm ? (
          <>
            <div className="red">
              {`Dispenser: ${site.jackpot.active ? (CDM_STATE_LABELS[site.cdm.state] || site.cdm.state) : 'STOPPED - ' + (site.jackpot.reason || 'stopped')}`}
            </div>
            <div className="amber">{`Interlock: site inhibit ${site.cdm.inhibited ? 'ON' : 'OFF'}`}</div>
            <div className="amber">
              {`Safe door: ${site.cdm.safe_closed === true ? 'closed' : site.cdm.safe_closed === false ? 'open' : 'not reported'}`}
            </div>
            <div className="amber">Site logging: every bundle reported on the site bus</div>
          </>
        ) : (
          <div className="red">Dispenser: no link to the site bus - figures simulated</div>
        )}
      </div>
      {(jackpotAmount > 50000 || (jackpotLive && site && !site.jackpot.active)) && (
        <div style={{ marginTop: '16px', fontSize: '20px', color: 'var(--atm-text-dim)' }}>
          [Click to end dispense test]
        </div>
      )}
    </div>
  );

  if (pc === 'OFF') {
    return <div className="pc-off" data-pc="OFF" />;
  }
  if (pc === 'BOOTING') {
    return (
      <div className="pc-boot" data-pc="BOOTING">
        <div className="pc-boot-brand">Mars Banking Initiative</div>
        <div className="pc-boot-model">SpaceATM SA-7000</div>
        <div className="pc-boot-text">Starting, please wait</div>
        <div className="pc-boot-bar"><span /></div>
      </div>
    );
  }

  return (
    <>
      {screen === 'pin' && renderPinScreen()}
      {screen === 'menu' && renderMenu()}
      {screen === 'balance' && renderBalance()}
      {screen === 'withdraw' && renderWithdraw()}
      {screen === 'deposit' && renderDeposit()}
      {screen === 'history' && renderHistory()}
      {screen === 'service' && renderServiceMenu()}
      {screen === 'diagnostics' && renderDiagnostics()}
      {screen === 'cassette' && renderCassette()}
      {jackpotActive && renderJackpot()}
    </>
  );
}
