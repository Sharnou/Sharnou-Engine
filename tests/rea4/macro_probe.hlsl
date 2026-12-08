#ifndef REA4_TINT_MODE
#error REA4_TINT_MODE was not supplied
#endif
#if REA4_TINT_MODE != 7
#error REA4_TINT_MODE has an unexpected value
#endif
struct REA4_PSIn { float4 Position : SV_POSITION; };
float4 PS(REA4_PSIn input) : SV_TARGET
{
#if REA4_TINT_MODE == 7
    return float4(0.7, 0.2, 0.1, 1.0);
#else
    return float4(0.1, 0.2, 0.7, 1.0);
#endif
}
