const linkClass = "underline-offset-2 hover:underline hover:text-neutral-300";

export function SiteCredit() {
  return (
    <footer className="w-full shrink-0 border-t border-neutral-500/20 py-2 text-center text-xs text-neutral-500">
      Portfolio demo by{" "}
      <a href="https://jeromejoseph.dev" target="_blank" rel="noopener noreferrer" className={linkClass}>
        Jerome Joseph
      </a>
      <span className="mx-2" aria-hidden="true">·</span>
      Data resets regularly
      <span className="mx-2" aria-hidden="true">·</span>
      <a href="https://github.com/Jeromejosephh/FluxEngine" target="_blank" rel="noopener noreferrer" className={linkClass}>
        GitHub
      </a>
    </footer>
  );
}
