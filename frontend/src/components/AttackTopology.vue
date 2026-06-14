<script setup lang="ts">
/**
 * AttackTopology — ECharts force-directed attack-chain graph.
 *
 * Node categories
 * --------------
 * 0 — attacker          (red diamond,  fixed position left)
 * 1 — external asset    (blue circle,  perimeter)
 * 2 — internal asset    (green circle, internal network)
 * 3 — compromised       (red circle,   effectScatter breathing ring)
 *
 * Edges carry a ``label`` — typically CVE ID, protocol, or technique name.
 *
 * Props
 * -----
 *   taskId        — fetch topology data from backend for this task
 *   assets        — NmapHost[] from Arsenal
 *   credentials   — Credential[] from Arsenal
 *   vulns         — VulnRecord[] from Arsenal
 *
 * Exposed: addNode, addEdge, loadFromArsenalData, clearGraph, fitView, getChartImage
 */
import { ref, onMounted, onUnmounted, nextTick, watch } from 'vue'
import * as echarts from 'echarts/core'
import { GraphChart, EffectScatterChart } from 'echarts/charts'
import { TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([GraphChart, EffectScatterChart, TooltipComponent, LegendComponent, CanvasRenderer])

interface TopoNode { id: string; name: string; category: number; symbolSize?: number }
interface TopoEdge { source: string; target: string; label: string; lineStyle?: { color: string; width: number; type?: string } }

interface NmapHost {
  ip: string; hostname: string; os: string; vendor: string; status: string
  ports: { port: number; protocol: string; state: string; service: string; product: string; version: string }[]
}
interface Credential { protocol: string; ip: string; port: number; username: string; password_masked: string; success: boolean }
interface VulnRecord { cve: string; name: string; severity: string; exploit_available: boolean }

const props = defineProps<{
  taskId?: string
  assets?: NmapHost[]
  credentials?: Credential[]
  vulns?: VulnRecord[]
}>()

const containerRef = ref<HTMLDivElement>()
let chart: echarts.ECharts | null = null

// ── data ────────────────────────────────────────────────────────────────

const nodes = ref<TopoNode[]>([])
const edges = ref<TopoEdge[]>([])

const categories = [
  { name: '攻击者',  itemStyle: { color: '#ef4444' }, symbol: 'diamond' },
  { name: '外网资产', itemStyle: { color: '#60a5fa' }, symbol: 'circle' },
  { name: '内网资产', itemStyle: { color: '#4ade80' }, symbol: 'circle' },
  { name: '已控资产', itemStyle: { color: '#ef4444' }, symbol: 'circle' },
]

// ── option builder ─────────────────────────────────────────────────────

function buildOption() {
  const compromisedIds = new Set(
    nodes.value.filter(n => n.category === 3).map(n => n.id)
  )

  return {
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'item' as const,
      formatter: (p: any) => {
        if (p.dataType === 'edge') {
          return `攻击路径: ${p.data.label || '(无标注)'}`
        }
        return `<b>${p.name}</b><br/>${categories[p.data.category]?.name ?? ''}`
      },
    },
    legend: {
      data: categories.map(c => c.name),
      bottom: 8,
      textStyle: { color: '#94a3b8', fontSize: 10 },
    },
    series: [
      // ── Graph (force layout) ────────────────────────────────────
      {
        type: 'graph',
        layout: 'force',
        roam: true,
        draggable: true,
        force: {
          repulsion: 400,
          edgeLength: [150, 320],
          gravity: 0.1,
          friction: 0.6,
        },
        categories,
        data: nodes.value.map(n => ({
          ...n,
          symbol: categories[n.category]?.symbol ?? 'circle',
          symbolSize: n.symbolSize ?? (n.category === 0 ? 48 : n.category === 3 ? 32 : 24),
          itemStyle: n.category === 3 ? {
            color: '#ef4444',
            borderColor: '#ef4444',
            borderWidth: 2,
            shadowBlur: 20,
            shadowColor: 'rgba(239, 68, 68, 0.5)',
          } : undefined,
          label: {
            show: true,
            position: 'right',
            fontSize: 11,
            color: '#e2e8f0',
            formatter: '{b}',
          },
        })),
        edges: edges.value.map(e => ({
          source: e.source,
          target: e.target,
          label: {
            show: true,
            formatter: e.label || '',
            fontSize: 9,
            color: e.label ? '#fbbf24' : '#475569',
            backgroundColor: e.label ? 'rgba(15, 23, 42, 0.85)' : undefined,
            padding: e.label ? [2, 4] : undefined,
            borderRadius: 3,
          },
          lineStyle: {
            color: e.lineStyle?.color ?? (e.label ? '#fbbf24' : '#475569'),
            width: e.lineStyle?.width ?? (e.label ? 2 : 1),
            curveness: 0.25,
            type: e.lineStyle?.type ?? 'solid',
          } as any,
        })),
        emphasis: {
          focus: 'adjacency' as const,
          lineStyle: { width: 3 },
        },
      },
      // ── effectScatter overlay — breathing red ring on compromised ──
      {
        type: 'effectScatter',
        coordinateSystem: 'graph',
        data: nodes.value
          .filter(n => n.category === 3)
          .map(n => ({ ...n, symbolSize: 28 })),
        rippleEffect: {
          brushType: 'stroke' as const,
          period: 2.5,
          scale: 2.8,
          color: '#ef4444',
        },
        zlevel: 1,
        showEffectOn: 'render' as const,
        itemStyle: { color: '#ef4444' },
      },
    ],
  }
}

// ── public API ─────────────────────────────────────────────────────────

function addNode(id: string, label: string, category: number) {
  nodes.value = nodes.value.filter(n => n.id !== id)
  nodes.value.push({ id, name: label, category })
  refresh()
}

function addEdge(source: string, target: string, label: string, dashed = false) {
  // Prevent duplicate
  const exists = edges.value.some(e => e.source === source && e.target === target)
  if (exists) return
  edges.value.push({
    source,
    target,
    label,
    lineStyle: {
      color: label ? '#fbbf24' : '#475569',
      width: label ? 2 : 1,
      type: dashed ? 'dashed' : 'solid',
    },
  })
  refresh()
}

function clearGraph() {
  nodes.value = []
  edges.value = []
  refresh()
}

function fitView() {
  chart?.dispatchAction({ type: 'restore' })
}

function refresh() {
  if (!chart) return
  chart.setOption(buildOption(), { replaceMerge: ['series'] })
}

function getChartImage(): string | null {
  return chart?.getDataURL({ type: 'png', pixelRatio: 2, backgroundColor: '#0f172a' }) ?? null
}

// ── Arsenal data → topology graph builder ──────────────────────────────

let loadedTaskId = ''

function buildFromArsenalData() {
  if (!props.assets?.length) return

  clearGraph()

  // 1. Attacker node (always present)
  addNode('attacker', 'Attacker\n攻击者', 0)

  // 2. For each host, place on perimeter or internal based on IP
  const perimeterHosts: string[] = []
  const internalHosts: string[] = []

  for (const host of props.assets) {
    const isPrivate = host.ip.startsWith('10.') || host.ip.startsWith('172.') || host.ip.startsWith('192.168.')
    const hostId = `host-${host.ip.replace(/\./g, '-')}`
    const cat = isPrivate ? 2 : 1
    const shortLabel = `${host.ip}\n${host.hostname || host.os || ''}`.trim()

    if (isPrivate) { internalHosts.push(hostId) } else { perimeterHosts.push(hostId) }

    // Check if this host has been compromised
    const isCompromised = props.credentials?.some(
      c => c.ip === host.ip && c.success
    )
    const hasVuln = props.vulns?.some(v => v.exploit_available)
    const finalCat = isCompromised ? 3 : cat

    if (!nodes.value.find(n => n.id === hostId)) {
      addNode(hostId, shortLabel, finalCat)
    }

    // Connect attacker → perimeter hosts
    if (!isPrivate) {
      addEdge('attacker', hostId, '', true)
    }
  }

  // 3. Link perimeter → internal with credential/vuln labels
  for (const cred of (props.credentials ?? [])) {
    if (!cred.success) continue
    const targetId = `host-${cred.ip.replace(/\./g, '-')}`

    // Find a perimeter host that can reach this
    const pivotHost = perimeterHosts[0]
    if (pivotHost && internalHosts.includes(targetId) && pivotHost !== targetId) {
      const label = `${cred.protocol} 弱口令\n${cred.username}:${'*'.repeat(cred.password_masked.length || 4)}`
      addEdge(pivotHost, targetId, label)
    }
  }

  // 4. Label with CVE where applicable
  for (const vuln of (props.vulns ?? [])) {
    if (!vuln.exploit_available) continue
    // Attach CVE to a relevant edge
    const existingEdge = edges.value.find(e => e.label && e.label.includes('弱口令'))
    if (existingEdge) {
      existingEdge.label = `CVE ${vuln.cve.replace('CVE-', '')}\n${vuln.severity.toUpperCase()}`
      existingEdge.lineStyle = { color: '#ef4444', width: 2.5, type: 'solid' }
    }
  }

  // 5. Add internal lateral movement edges
  for (let i = 1; i < internalHosts.length; i++) {
    const vuln = props.vulns?.[i - 1]
    if (vuln?.exploit_available) {
      addEdge(internalHosts[i - 1], internalHosts[i], `CVE ${vuln.cve.replace('CVE-', '')}`)
    } else {
      addEdge(internalHosts[i - 1], internalHosts[i], '', true)
    }
  }

  refresh()
}

// ── lifecycle ──────────────────────────────────────────────────────────

onMounted(async () => {
  await nextTick()
  if (!containerRef.value) return

  chart = echarts.init(containerRef.value, 'dark')
  chart.setOption(buildOption())
  chart.on('dblclick', fitView)

  const observer = new ResizeObserver(() => chart?.resize())
  observer.observe(containerRef.value)
  ;(containerRef.value as any)._observer = observer
})

onUnmounted(() => {
  const observer = (containerRef.value as any)?._observer as ResizeObserver | undefined
  observer?.disconnect()
  chart?.dispose()
  chart = null
})

// Watch for data changes
watch(
  () => [props.assets, props.credentials, props.vulns, props.taskId],
  () => {
    if (!props.taskId) return
    if (loadedTaskId === props.taskId && !props.assets?.length) return
    loadedTaskId = props.taskId ?? ''
    if (props.assets?.length) {
      buildFromArsenalData()
    }
  },
  { immediate: true, deep: true },
)

defineExpose({ addNode, addEdge, loadFromArsenalData: buildFromArsenalData, clearGraph, fitView, refresh, getChartImage })
</script>

<template>
  <div ref="containerRef" class="h-full w-full" />
</template>
