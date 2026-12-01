import React, { useEffect, useState } from 'react';

export const TelemetryRail: React.FC = () => {
  const [scrollPercent, setScrollPercent] = useState<string>('000');

  useEffect(() => {
    const handleScroll = () => {
      const docHeight = document.documentElement.scrollHeight - window.innerHeight;
      if (docHeight <= 0) {
        setScrollPercent('000');
        return;
      }
      const scrollPos = window.scrollY;
      const pct = Math.min(100, Math.max(0, Math.round((scrollPos / docHeight) * 100)));
      setScrollPercent(pct.toString().padStart(3, '0'));
    };

    window.addEventListener('scroll', handleScroll, { passive: true });
    handleScroll();
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  return (
    <aside
      className="fixed left-0 top-[72px] bottom-[64px] w-[36px] border-r border-line hidden lg:flex flex-col justify-between items-center py-6 select-none z-30 bg-canvas"
      aria-hidden="true"
    >
      <span className="telemetry text-text-3">000</span>
      <span className="telemetry text-text-2 tracking-telemetry transform -rotate-90 origin-center whitespace-nowrap">
        {scrollPercent}
      </span>
      <span className="telemetry text-text-3">100</span>
    </aside>
  );
};

