import { useEffect, useRef } from "react";

import { createAgentScene, type AgentScene } from "../three/agentScene";
import type { GraphView } from "../types";

export function AgentGraph({ data }: { data: GraphView | null }) {
  const mountRef = useRef<HTMLDivElement>(null);
  const sceneRef = useRef<AgentScene | null>(null);

  useEffect(() => {
    if (!mountRef.current) return;
    const scene = createAgentScene(mountRef.current);
    sceneRef.current = scene;
    return () => {
      scene.dispose();
      sceneRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (data) sceneRef.current?.setData(data);
  }, [data]);

  return <div ref={mountRef} className="h-full w-full" aria-hidden="true" />;
}
