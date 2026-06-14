<script setup lang="ts">
/**
 * HackerTerminal — xterm.js terminal with colour-coded, typewriter-effect logging.
 *
 * Exposed methods (via defineExpose):
 *   appendLog(text: string, type: 'ai_think' | 'tool_exec' | 'vuln_found' | 'shell_got')
 *   clear()
 */

import { ref, onMounted, onUnmounted, nextTick } from 'vue'
import { Terminal } from 'xterm'
import { FitAddon } from 'xterm-addon-fit'
import 'xterm/css/xterm.css'

// ── colour map ───────────────────────────────────────────────────────

type LogType = 'ai_think' | 'tool_exec' | 'vuln_found' | 'shell_got' | 'planner' | 'sandbox' | 'error'

const COLORS: Record<LogType, string> = {
  planner:     '\x1b[38;2;96;165;250m',   // blue    — LangGraph planner node
  ai_think:    '\x1b[38;2;96;165;250m',   // blue    — AI reasoning / plan output
  tool_exec:   '\x1b[38;2;0;255;65m',      // green   — tool execution / executor node
  sandbox:     '\x1b[38;2;192;132;252m',   // purple  — Docker sandbox PoC execution
  vuln_found:  '\x1b[38;2;251;191;36m',    // yellow  — vulnerability discovered
  shell_got:   '\x1b[38;2;239;68;68m',     // red     — shell obtained / critical
  error:       '\x1b[38;2;239;68;68m',     // red     — errors / timeouts
}

const RESET = '\x1b[0m'

// ── refs ─────────────────────────────────────────────────────────────

const containerRef = ref<HTMLDivElement>()
let term: Terminal
let fitAddon: FitAddon

// ── typing queue ─────────────────────────────────────────────────────

interface QueueItem {
  text: string
  type: LogType
}

const queue: QueueItem[] = []
let typing = false

async function drainQueue() {
  if (typing || queue.length === 0) return
  typing = true

  const item = queue.shift()!
  const isAi = item.type === 'ai_think'

  term.write(COLORS[item.type])

  if (isAi) {
    for (const ch of item.text) {
      term.write(ch)
      await new Promise(r => setTimeout(r, 12 + Math.random() * 18))
    }
    term.write(RESET + '\r\n')
  } else {
    term.write(item.text + RESET + '\r\n')
  }

  typing = false
  // Continue after a tiny gap so consecutive ai_think lines don't blur
  setTimeout(() => drainQueue(), isAi ? 80 : 0)
}

function appendLog(text: string, type: LogType = 'tool_exec') {
  queue.push({ text, type })
  drainQueue()
}

function clear() {
  term.clear()
  queue.length = 0
}

// ── lifecycle ────────────────────────────────────────────────────────

onMounted(async () => {
  await nextTick()

  term = new Terminal({
    theme: {
      background: '#000000',
      foreground: '#00ff41',
      cursor: '#00ff41',
      cursorAccent: '#000000',
      selectionBackground: 'rgba(0, 255, 65, 0.25)',
      black:   '#1a1a2e',
      red:     '#ef4444',
      green:   '#00ff41',
      yellow:  '#fbbf24',
      blue:    '#60a5fa',
      magenta: '#c084fc',
      cyan:    '#22d3ee',
      white:   '#e2e8f0',
    },
    fontSize: 13,
    fontFamily: "'Cascadia Code', 'Fira Code', 'JetBrains Mono', 'Consolas', monospace",
    cursorBlink: true,
    cursorStyle: 'bar',
    allowProposedApi: true,
    disableStdin: true,
  })

  fitAddon = new FitAddon()
  term.loadAddon(fitAddon)

  if (containerRef.value) {
    term.open(containerRef.value)
    fitAddon.fit()
  }

  // Welcome banner
  term.writeln(COLORS.tool_exec + '╔══════════════════════════════════════════════╗' + RESET)
  term.writeln(COLORS.tool_exec + '║   Automated Pentest Platform — Live Console  ║' + RESET)
  term.writeln(COLORS.tool_exec + '╚══════════════════════════════════════════════╝' + RESET)
  term.writeln('')

  // Resize listener
  const observer = new ResizeObserver(() => {
    setTimeout(() => fitAddon.fit(), 16)
  })
  if (containerRef.value) observer.observe(containerRef.value)

  // Cleanup on unmount
  ;(containerRef.value as any)._observer = observer
})

onUnmounted(() => {
  const observer = (containerRef.value as any)?._observer as ResizeObserver | undefined
  observer?.disconnect()
  queue.length = 0
  typing = false
  term?.dispose()
})

defineExpose({ appendLog, clear })
</script>

<template>
  <div ref="containerRef" class="h-full w-full" />
</template>
