
cbuffer Frame : register(b0) { row_major float4x4 WVP; float4 Tint; float4 UseTexture; };
Texture2D Albedo : register(t0); SamplerState Samp : register(s0);
struct VSIn { float3 p:POSITION; float3 n:NORMAL; float2 uv:TEXCOORD0; };
struct PSIn { float4 p:SV_POSITION; float3 n:NORMAL; float2 uv:TEXCOORD0; };
PSIn VS(VSIn i) { PSIn o; o.p=mul(float4(i.p,1),WVP); o.n=i.n; o.uv=i.uv; return o; }
float4 PS(PSIn i):SV_TARGET { float3 L=normalize(float3(.35,.8,-.45)); float d=max(dot(normalize(i.n),L),.18); float4 a=Tint; if (UseTexture.x > .5) a*=Albedo.Sample(Samp,i.uv); return float4(a.rgb*d,a.a); }
