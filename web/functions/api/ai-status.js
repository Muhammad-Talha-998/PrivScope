export function onRequestGet({env}) {
  return Response.json({available: env.PRIVSCOPE_AI_ENABLED==='1' && !!env.AI,provider:'Cloudflare Workers AI',model:'Google Gemma 4'}, {headers:{'Cache-Control':'no-store'}});
}
