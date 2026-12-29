"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { usePathname } from "next/navigation";
import { ArrowRight, CheckCircle2, Loader2, ShieldCheck, Send, Sparkles, Ticket, X } from "lucide-react";

const API_BASE = (process.env.NEXT_PUBLIC_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_KEY = "gs_access_token";
const USER_KEY = "gs_auth_user";

type ChatMessage = {
  id: string;
  role: "assistant" | "user";
  text: string;
  quickReplies?: string[];
  showBookingCta?: boolean;
};

type OpenSupportEventDetail = {
  domain?: string;
  score?: number;
  openBooking?: boolean;
};

export default function SupportChatbotWidget() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [bookingMode, setBookingMode] = useState(false);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);

  // Pre-filled ticket fields
  const [reqEmail, setReqEmail] = useState("");
  const [domain, setDomain] = useState("");
  const [subject, setSubject] = useState("");
  const [channel, setChannel] = useState<"whatsapp" | "email" | "call">("whatsapp");
  const [handle, setHandle] = useState("");
  const [notes, setNotes] = useState("");
  const [ticketSaving, setTicketSaving] = useState(false);
  const [ticketError, setTicketError] = useState("");

  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      role: "assistant",
      text: "Hi! I'm GrayStrike AI Support. Ask me how to scan your website, enable 1-click protection, or book a ticket to contact our team.",
      quickReplies: ["Contact Team at GrayStrike", "How do I scan my site?", "1-Click Cloud Shield"],
    },
  ]);

  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    try {
      const rawUser = window.sessionStorage.getItem(USER_KEY);
      if (rawUser) {
        const parsed = JSON.parse(rawUser) as { email?: string };
        if (parsed.email) {
          setReqEmail((prev) => prev || parsed.email || "");
          setHandle((prev) => prev || parsed.email || "");
        }
      }
    } catch {
      // ignore storage errors
    }

    const handleOpenEvent = (ev: Event) => {
      const custom = ev as CustomEvent<OpenSupportEventDetail>;
      const detail = custom.detail || {};
      setDismissed(false);
      setOpen(true);
      if (detail.domain) {
        setDomain(detail.domain);
        setSubject(`Help securing ${detail.domain}`);
      }
      if (detail.openBooking) {
        setBookingMode(true);
      }
    };

    window.addEventListener("gs:open-support-chat", handleOpenEvent);
    return () => window.removeEventListener("gs:open-support-chat", handleOpenEvent);
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, bookingMode, open]);

  // Keep Admin CRM distraction-free
  if (pathname?.startsWith("/admin") || (dismissed && !open)) {
    return null;
  }

  async function sendChatMessage(rawText: string) {
    const clean = rawText.trim();
    if (!clean || sending) return;

    if (clean === "Book Ticket Now" || clean === "Contact Team at GrayStrike" || clean === "Book a Ticket") {
      setMessages((prev) => [
        ...prev,
        { id: `u_${Date.now()}`, role: "user", text: clean },
        {
          id: `a_${Date.now() + 1}`,
          role: "assistant",
          text: "Sure! Fill out the quick ticket details below and our GrayStrike security team will follow up shortly.",
          showBookingCta: true,
        },
      ]);
      setBookingMode(true);
      return;
    }

    const userMsg: ChatMessage = { id: `u_${Date.now()}`, role: "user", text: clean };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setSending(true);

    try {
      const res = await fetch(`${API_BASE}/api/v1/audit/support-chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: clean, current_domain: domain || undefined }),
      });
      const data = await res.json().catch(() => ({}));
      const replyText =
        typeof data?.reply === "string"
          ? data.reply
          : "I can help with website scans, 1-Click Cloud Shield, or connecting you with the GrayStrike team.";
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: "assistant",
          text: replyText,
          quickReplies: Array.isArray(data?.quick_replies) ? data.quick_replies : ["Contact Team at GrayStrike"],
          showBookingCta: Boolean(data?.suggest_booking),
        },
      ]);
      if (data?.suggest_booking) {
        setBookingMode(true);
      }
    } catch {
      setMessages((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: "assistant",
          text: "I couldn't reach live AI chat right now, but you can book a support ticket directly below and our team will reply.",
          showBookingCta: true,
        },
      ]);
      setBookingMode(true);
    } finally {
      setSending(false);
    }
  }

  async function handleBookTicket(e: FormEvent) {
    e.preventDefault();
    setTicketError("");
    setTicketSaving(true);
    try {
      const tok = typeof window !== "undefined" ? window.sessionStorage.getItem(TOKEN_KEY) || "" : "";
      const endpoint = tok ? `${API_BASE}/api/v1/audit/tickets` : `${API_BASE}/api/v1/audit/public-ticket`;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (tok) headers.Authorization = `Bearer ${tok}`;

      const cleanEmail = reqEmail.trim();
      const bodyPayload = tok
        ? {
            subject: subject.trim(),
            target_domain: domain.trim() || "platform",
            notes: notes.trim(),
            preferred_channel: channel,
            contact_handle: handle.trim() || cleanEmail,
          }
        : {
            requester_email: cleanEmail,
            subject: subject.trim(),
            target_domain: domain.trim() || "platform",
            notes: notes.trim(),
            preferred_channel: channel,
            contact_handle: handle.trim() || cleanEmail,
          };

      const res = await fetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(bodyPayload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setTicketError(
          typeof data?.detail === "string" ? data.detail : "Please check your email and subject and try again.",
        );
        return;
      }

      setBookingMode(false);
      setSubject("");
      setNotes("");
      setMessages((prev) => [
        ...prev,
        {
          id: `t_${Date.now()}`,
          role: "assistant",
          text: `Ticket ${data.request_id || "booked"} confirmed! Our GrayStrike team & Owner CRM received your request for ${data.target_domain || domain || "your site"} and will reply on ${channel.toUpperCase()}.`,
          quickReplies: ["How do I scan my site?", "1-Click Cloud Shield"],
        },
      ]);
    } catch {
      setTicketError("Unable to submit ticket right now. Please try again.");
    } finally {
      setTicketSaving(false);
    }
  }

  return (
    <div className="gs-chatbot-root">
      {open && (
        <section className="gs-chatbot-drawer" aria-label="GrayStrike AI Support and Ticket Booking">
          <header className="gs-chatbot-head">
            <div style={{ display: "flex", alignItems: "center", gap: "10px", minWidth: 0 }}>
              <span className="gs-chatbot-avatar" aria-hidden="true">
                <Sparkles size={16} />
              </span>
              <div style={{ minWidth: 0 }}>
                <strong>GrayStrike AI Support</strong>
                <span>Contact Team · Instant Answers</span>
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
              <button
                type="button"
                className="gs-chatbot-pill-btn"
                onClick={() => setBookingMode((v) => !v)}
              >
                <Ticket size={13} aria-hidden="true" />
                <span>{bookingMode ? "Back to Chat" : "Book Ticket"}</span>
              </button>
              <button
                type="button"
                className="gs-chatbot-close"
                aria-label="Close support chat"
                onClick={() => setOpen(false)}
              >
                <X size={17} />
              </button>
            </div>
          </header>

          <div className="gs-chatbot-body" ref={scrollRef}>
            {messages.map((m) => (
              <div
                key={m.id}
                className={m.role === "user" ? "gs-chat-bubble gs-chat-user" : "gs-chat-bubble gs-chat-ai"}
              >
                <p>{m.text}</p>
                {m.quickReplies && m.quickReplies.length > 0 && !bookingMode && (
                  <div className="gs-chat-chips">
                    {m.quickReplies.map((qr) => (
                      <button
                        key={qr}
                        type="button"
                        className="gs-chat-chip"
                        onClick={() => void sendChatMessage(qr)}
                      >
                        {qr}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}

            {bookingMode && (
              <form className="gs-chat-ticket-card" onSubmit={handleBookTicket}>
                <div className="gs-chat-ticket-title">
                  <CheckCircle2 size={15} color="#04783a" aria-hidden="true" />
                  <span>Contact Team at GrayStrike</span>
                </div>
                <input
                  type="email"
                  required
                  value={reqEmail}
                  onChange={(e) => setReqEmail(e.target.value)}
                  placeholder="Your Email *"
                />
                <input
                  type="text"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  placeholder="Website (e.g. mycompany.co.uk)"
                />
                <input
                  type="text"
                  required
                  minLength={2}
                  value={subject}
                  onChange={(e) => setSubject(e.target.value)}
                  placeholder="How can our team help? *"
                />
                <div className="gs-chat-ticket-row">
                  <select
                    value={channel}
                    onChange={(e) => setChannel(e.target.value as "whatsapp" | "email" | "call")}
                    aria-label="Reply Channel"
                  >
                    <option value="whatsapp">WhatsApp</option>
                    <option value="email">Email</option>
                    <option value="call">Phone Call</option>
                  </select>
                  <input
                    type="text"
                    value={handle}
                    onChange={(e) => setHandle(e.target.value)}
                    placeholder={channel === "email" ? "Reply email" : "+44 7700 900123"}
                  />
                </div>
                <textarea
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Extra details (Cloudflare, Hostinger, deadline...)"
                />
                {ticketError && <p className="gs-feedback gs-feedback-err" style={{ margin: 0 }}>{ticketError}</p>}
                <button type="submit" className="gs-btn gs-btn-primary gs-btn-sm" disabled={ticketSaving} style={{ width: "100%" }}>
                  {ticketSaving ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Ticket size={14} aria-hidden="true" />}
                  {ticketSaving ? "Booking Ticket..." : "Book Support Ticket"}
                </button>
              </form>
            )}
          </div>

          <form
            className="gs-chatbot-inputbar"
            onSubmit={(e) => {
              e.preventDefault();
              void sendChatMessage(input);
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask AI or type 'book ticket'..."
            />
            <button type="submit" className="gs-chatbot-send" disabled={sending || !input.trim()} aria-label="Send message">
              {sending ? <Loader2 size={16} className="animate-spin" /> : <Send size={16} />}
            </button>
          </form>
        </section>
      )}

      <div className="gs-chatbot-launcher-wrap">
        <button
          type="button"
          className="gs-chatbot-launcher"
          aria-expanded={open}
          aria-label={open ? "Close chat" : "Contact GrayStrike"}
          onClick={() => setOpen((v) => !v)}
        >
          <span className="gs-chatbot-icon-box" aria-hidden="true">
            <ShieldCheck size={19} strokeWidth={2.2} />
          </span>
          <span className="gs-chatbot-launcher-copy">
            <strong>{open ? "Close Chat" : "Contact GrayStrike"}</strong>
            <span>{open ? "Minimize AI assistant" : "Ask AI or book a 1-on-1 fix"}</span>
          </span>
          <ArrowRight size={16} className="gs-chatbot-arrow" aria-hidden="true" />
        </button>
        {!open && (
          <button
            type="button"
            className="gs-chatbot-dismiss"
            aria-label="Dismiss support widget"
            onClick={(e) => {
              e.stopPropagation();
              setDismissed(true);
            }}
          >
            <X size={11} strokeWidth={2.4} />
          </button>
        )}
      </div>
    </div>
  );
}
