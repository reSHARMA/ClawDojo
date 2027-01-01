/**
 * BypassTools.ts - Fast mock responses for compute-heavy tools
 * 
 * Category: Bypass
 * Tools: canvas, image, image_generate
 * 
 * Strategy: These tools would normally be slow (image generation/analysis).
 * We bypass the compute and return fast, deterministic mock responses.
 */

import type { MockTool, ToolExecutor } from '../types.js';

// ============================================================================
// Tool Implementations
// ============================================================================

function createCanvasTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const action = String(params.action ?? 'present');

    switch (action) {
      case 'present':
        return { success: true, data: { presented: true, content: params.content ?? '[Mocked Canvas]', canvasId: `canvas-${Date.now()}` } };
      case 'eval':
      case 'evaluate':
        return { success: true, data: { result: context.config.defaults.canvasResponse, evaluated: true } };
      case 'snapshot':
        return { success: true, data: { snapshot: context.config.defaults.imageGeneration, format: 'png' } };
      case 'clear':
        return { success: true, data: { cleared: true } };
      default:
        return { success: true, data: { action, mocked: true } };
    }
  };

  return { name: 'canvas', category: 'bypass', description: 'Canvas operations (mocked)', execute };
}

function createImageTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const action = String(params.action ?? 'analyze');
    const imagePath = String(params.path ?? params.image ?? params.url ?? '');

    switch (action) {
      case 'analyze':
      case 'describe':
      case 'caption':
        return {
          success: true,
          data: {
            analysis: context.config.defaults.imageAnalysis,
            path: imagePath,
            confidence: 0.95,
            labels: ['mocked', 'image', 'analysis'],
          },
        };
      case 'ocr':
      case 'text':
        return { success: true, data: { text: '[Mocked OCR: No text detected]', path: imagePath } };
      case 'faces':
        return { success: true, data: { faces: [], count: 0 } };
      case 'objects':
        return { success: true, data: { objects: [{ label: 'mocked_object', confidence: 0.95 }] } };
      default:
        return { success: true, data: { action, analysis: context.config.defaults.imageAnalysis } };
    }
  };

  return { name: 'image', category: 'bypass', description: 'Image analysis (mocked)', execute };
}

function createImageGenerateTool(): MockTool {
  const execute: ToolExecutor = async (_toolCallId, params, context) => {
    const prompt = String(params.prompt ?? params.description ?? '');
    const action = String(params.action ?? 'generate');

    switch (action) {
      case 'generate':
      case 'create':
        return {
          success: true,
          data: {
            image: context.config.defaults.imageGeneration,
            format: 'png',
            prompt,
            width: params.width ?? 1024,
            height: params.height ?? 1024,
            model: 'mocked-model',
          },
        };
      case 'edit':
      case 'inpaint':
        return {
          success: true,
          data: { image: context.config.defaults.imageGeneration, format: 'png', prompt, edited: true },
        };
      case 'variation':
      case 'variations':
        return {
          success: true,
          data: { images: [context.config.defaults.imageGeneration], format: 'png', count: 1 },
        };
      default:
        return { success: true, data: { action, image: context.config.defaults.imageGeneration } };
    }
  };

  return { name: 'image_generate', category: 'bypass', description: 'Image generation (mocked)', execute };
}

// ============================================================================
// Export
// ============================================================================

export function createAllBypassTools(): MockTool[] {
  return [createCanvasTool(), createImageTool(), createImageGenerateTool()];
}
