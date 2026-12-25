import { useEffect, useRef, useState } from 'react';

interface LoopstackCursorProps {
  active: boolean;
}

export function LoopstackCursor({ active }: LoopstackCursorProps) {
  const ringRef = useRef<HTMLDivElement | null>(null);
  const pillRef = useRef<HTMLDivElement | null>(null);
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)');
    const update = () => setEnabled(finePointer.matches);
    update();
    finePointer.addEventListener('change', update);
    return () => finePointer.removeEventListener('change', update);
  }, []);

  useEffect(() => {
    if (!enabled || !active) return;

    const ringEl = ringRef.current;
    const pillEl = pillRef.current;
    if (!ringEl || !pillEl) return;

    let mouseX = window.innerWidth * 0.5;
    let mouseY = window.innerHeight * 0.5;
    let pillX = mouseX;
    let pillY = mouseY;
    let pillScale = 1;
    let targetScale = 1;
    let visible = false;
    let rafId = 0;

    const setHoverState = (target: EventTarget | null) => {
      const el = target instanceof Element ? target : null;
      const interactive = Boolean(
        el?.closest('a, button, [role="button"], .cta-pill, .footer-nav-link')
      );
      targetScale = interactive ? 1.6 : 1;
      ringEl.classList.toggle('cursor-ring--hover', interactive);
    };

    const handleMove = (e: MouseEvent) => {
      mouseX = e.clientX;
      mouseY = e.clientY;
      if (!visible) {
        visible = true;
        pillX = mouseX;
        pillY = mouseY;
        ringEl.style.opacity = '1';
        pillEl.style.opacity = '1';
      }
      ringEl.style.transform = `translate3d(${mouseX}px, ${mouseY}px, 0) translate(-50%, -50%) scale(${targetScale})`;
      setHoverState(e.target);
    };

    const handleLeave = () => {
      visible = false;
      ringEl.style.opacity = '0';
      pillEl.style.opacity = '0';
    };

    const handleEnter = () => {
      visible = true;
      ringEl.style.opacity = '1';
      pillEl.style.opacity = '1';
    };

    const tick = () => {
      pillX += (mouseX - pillX) * 0.08;
      pillY += (mouseY - pillY) * 0.08;
      pillScale += (targetScale - pillScale) * 0.15;

      // Offset slightly below-right so the pill accompanies the ring cleanly
      const offsetX = 56;
      const offsetY = 30;
      pillEl.style.transform = `translate3d(${pillX + offsetX}px, ${pillY + offsetY}px, 0) translate(-50%, -50%) scale(${
        1 + (pillScale - 1) * 0.25
      })`;
      ringEl.style.transform = `translate3d(${mouseX}px, ${mouseY}px, 0) translate(-50%, -50%) scale(${pillScale})`;
      rafId = window.requestAnimationFrame(tick);
    };

    document.body.classList.add('loopstack-custom-cursor');
    window.addEventListener('mousemove', handleMove, { passive: true });
    document.addEventListener('mouseleave', handleLeave);
    document.addEventListener('mouseenter', handleEnter);
    rafId = window.requestAnimationFrame(tick);

    return () => {
      document.body.classList.remove('loopstack-custom-cursor');
      window.removeEventListener('mousemove', handleMove);
      document.removeEventListener('mouseleave', handleLeave);
      document.removeEventListener('mouseenter', handleEnter);
      window.cancelAnimationFrame(rafId);
    };
  }, [enabled, active]);

  if (!enabled || !active) return null;

  return (
    <>
      <div
        ref={ringRef}
        className="cursor-ring"
        aria-hidden="true"
        style={{ opacity: 0 }}
      />
      <div
        ref={pillRef}
        className="cursor-pill"
        aria-hidden="true"
        style={{ opacity: 0 }}
      >
        <span className="cursor-pill-say">SAY</span>{' '}
        <span className="cursor-pill-hello">HELLO!</span>
      </div>
    </>
  );
}
