"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { loginWhenAwake, wakeServer } from "@/src/api";

const EMAIL = process.env.NEXT_PUBLIC_DEMO_EMAIL;
const PASSWORD = process.env.NEXT_PUBLIC_DEMO_PASSWORD;
const SLOW_AFTER_MS = 3000;

const className =
  "inline-flex min-h-11 items-center justify-center rounded bg-[#007acc] px-5 text-sm font-medium text-white transition-colors hover:bg-[#0069ac] disabled:opacity-60";

export function DemoButton() {
  const router = useRouter();
  const [opening, setOpening] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(wakeServer, []);

  if (!EMAIL || !PASSWORD) {
    return (
      <Link href="/login" className={className}>
        Sign in
      </Link>
    );
  }

  async function openDemo(email: string, password: string) {
    setOpening(true);
    setMessage("");
    const slow = setTimeout(
      () => setMessage("Waking up the server… This can take up to a minute."),
      SLOW_AFTER_MS
    );
    try {
      const { access_token } = await loginWhenAwake(email, password);
      localStorage.setItem("token", access_token);
      router.push("/dashboard");
    } catch {
      setMessage("The demo couldn't open. Please try again in a minute.");
      setOpening(false);
    } finally {
      clearTimeout(slow);
    }
  }

  return (
    <>
      <button
        type="button"
        disabled={opening}
        onClick={() => openDemo(EMAIL, PASSWORD)}
        className={className}
      >
        {opening ? "Opening the demo…" : "Try the demo"}
      </button>
      <p role="status" className="order-last min-h-5 basis-full text-sm text-[#a6a6a6]">
        {message}
      </p>
    </>
  );
}
