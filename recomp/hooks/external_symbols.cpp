// ======================================================================
//
// external_symbols.cpp
//
// Libraries the original client is linked to and the hook DLL is not. Without a definition the
// linker gives such a name the address 0 (/FORCE:UNRESOLVED), and a live function that uses it fails.
//
// Miles Sound System: the original imports mss32.dll. Each name of an import slot used by our code is
// an alias of a pointer below, and the bind list puts that pointer on the slot in the original
// (data/recomp/global_manual.tsv), so both sides call the same loaded library.
//
// libxml2 and zlib are linked into the original. The functions below are replaced by a jump to the
// original's copy (data/recomp/crt_bind.tsv); their own body never runs.
//
// ======================================================================

#pragma comment(lib, "dinput8.lib")
#pragma comment(lib, "dxguid.lib")
#pragma comment(lib, "mswsock.lib")

#define IMPORT_SLOT(decorated, name) \
	extern "C" __declspec(selectany) void *name = 0; \
	__pragma(comment(linker, "/alternatename:__imp_" decorated "=_" #name)) \
	__pragma(comment(linker, "/include:_" #name))

// libpcre is linked into the original: the two pointers are bound to its variables.
extern "C" __declspec(selectany) void *pcre_malloc = 0;
extern "C" __declspec(selectany) void *pcre_free = 0;

IMPORT_SLOT("_AIL_3D_room_type@4", swg_iat_AIL_3D_room_type_4)
IMPORT_SLOT("_AIL_3D_sample_effects_level@4", swg_iat_AIL_3D_sample_effects_level_4)
IMPORT_SLOT("_AIL_3D_sample_offset@4", swg_iat_AIL_3D_sample_offset_4)
IMPORT_SLOT("_AIL_3D_sample_playback_rate@4", swg_iat_AIL_3D_sample_playback_rate_4)
IMPORT_SLOT("_AIL_3D_sample_status@4", swg_iat_AIL_3D_sample_status_4)
IMPORT_SLOT("_AIL_3D_sample_volume@4", swg_iat_AIL_3D_sample_volume_4)
IMPORT_SLOT("_AIL_WAV_info@8", swg_iat_AIL_WAV_info_8)
IMPORT_SLOT("_AIL_allocate_3D_sample_handle@4", swg_iat_AIL_allocate_3D_sample_handle_4)
IMPORT_SLOT("_AIL_allocate_sample_handle@4", swg_iat_AIL_allocate_sample_handle_4)
IMPORT_SLOT("_AIL_close_3D_listener@4", swg_iat_AIL_close_3D_listener_4)
IMPORT_SLOT("_AIL_close_3D_provider@4", swg_iat_AIL_close_3D_provider_4)
IMPORT_SLOT("_AIL_close_digital_driver@4", swg_iat_AIL_close_digital_driver_4)
IMPORT_SLOT("_AIL_close_stream@4", swg_iat_AIL_close_stream_4)
IMPORT_SLOT("_AIL_digital_CPU_percent@4", swg_iat_AIL_digital_CPU_percent_4)
IMPORT_SLOT("_AIL_digital_latency@4", swg_iat_AIL_digital_latency_4)
IMPORT_SLOT("_AIL_end_3D_sample@4", swg_iat_AIL_end_3D_sample_4)
IMPORT_SLOT("_AIL_end_sample@4", swg_iat_AIL_end_sample_4)
IMPORT_SLOT("_AIL_enumerate_3D_providers@12", swg_iat_AIL_enumerate_3D_providers_12)
IMPORT_SLOT("_AIL_file_error@0", swg_iat_AIL_file_error_0)
IMPORT_SLOT("_AIL_file_type@8", swg_iat_AIL_file_type_8)
IMPORT_SLOT("_AIL_get_preference@4", swg_iat_AIL_get_preference_4)
IMPORT_SLOT("_AIL_get_timer_highest_delay@0", swg_iat_AIL_get_timer_highest_delay_0)
IMPORT_SLOT("_AIL_init_sample@4", swg_iat_AIL_init_sample_4)
IMPORT_SLOT("_AIL_last_error@0", swg_iat_AIL_last_error_0)
IMPORT_SLOT("_AIL_lock@0", swg_iat_AIL_lock_0)
IMPORT_SLOT("_AIL_open_3D_listener@4", swg_iat_AIL_open_3D_listener_4)
IMPORT_SLOT("_AIL_open_3D_provider@4", swg_iat_AIL_open_3D_provider_4)
IMPORT_SLOT("_AIL_open_digital_driver@16", swg_iat_AIL_open_digital_driver_16)
IMPORT_SLOT("_AIL_open_stream@12", swg_iat_AIL_open_stream_12)
IMPORT_SLOT("_AIL_register_3D_EOS_callback@8", swg_iat_AIL_register_3D_EOS_callback_8)
IMPORT_SLOT("_AIL_register_EOS_callback@8", swg_iat_AIL_register_EOS_callback_8)
IMPORT_SLOT("_AIL_register_stream_callback@8", swg_iat_AIL_register_stream_callback_8)
IMPORT_SLOT("_AIL_release_3D_sample_handle@4", swg_iat_AIL_release_3D_sample_handle_4)
IMPORT_SLOT("_AIL_release_sample_handle@4", swg_iat_AIL_release_sample_handle_4)
IMPORT_SLOT("_AIL_sample_ms_position@12", swg_iat_AIL_sample_ms_position_12)
IMPORT_SLOT("_AIL_sample_playback_rate@4", swg_iat_AIL_sample_playback_rate_4)
IMPORT_SLOT("_AIL_sample_status@4", swg_iat_AIL_sample_status_4)
IMPORT_SLOT("_AIL_sample_volume_levels@12", swg_iat_AIL_sample_volume_levels_12)
IMPORT_SLOT("_AIL_serve@0", swg_iat_AIL_serve_0)
IMPORT_SLOT("_AIL_set_3D_orientation@28", swg_iat_AIL_set_3D_orientation_28)
IMPORT_SLOT("_AIL_set_3D_position@16", swg_iat_AIL_set_3D_position_16)
IMPORT_SLOT("_AIL_set_3D_rolloff_factor@8", swg_iat_AIL_set_3D_rolloff_factor_8)
IMPORT_SLOT("_AIL_set_3D_room_type@8", swg_iat_AIL_set_3D_room_type_8)
IMPORT_SLOT("_AIL_set_3D_sample_distances@12", swg_iat_AIL_set_3D_sample_distances_12)
IMPORT_SLOT("_AIL_set_3D_sample_effects_level@8", swg_iat_AIL_set_3D_sample_effects_level_8)
IMPORT_SLOT("_AIL_set_3D_sample_file@8", swg_iat_AIL_set_3D_sample_file_8)
IMPORT_SLOT("_AIL_set_3D_sample_loop_count@8", swg_iat_AIL_set_3D_sample_loop_count_8)
IMPORT_SLOT("_AIL_set_3D_sample_obstruction@8", swg_iat_AIL_set_3D_sample_obstruction_8)
IMPORT_SLOT("_AIL_set_3D_sample_occlusion@8", swg_iat_AIL_set_3D_sample_occlusion_8)
IMPORT_SLOT("_AIL_set_3D_sample_offset@8", swg_iat_AIL_set_3D_sample_offset_8)
IMPORT_SLOT("_AIL_set_3D_sample_playback_rate@8", swg_iat_AIL_set_3D_sample_playback_rate_8)
IMPORT_SLOT("_AIL_set_3D_sample_volume@8", swg_iat_AIL_set_3D_sample_volume_8)
IMPORT_SLOT("_AIL_set_3D_velocity_vector@16", swg_iat_AIL_set_3D_velocity_vector_16)
IMPORT_SLOT("_AIL_set_file_callbacks@16", swg_iat_AIL_set_file_callbacks_16)
IMPORT_SLOT("_AIL_set_named_sample_file@20", swg_iat_AIL_set_named_sample_file_20)
IMPORT_SLOT("_AIL_set_preference@8", swg_iat_AIL_set_preference_8)
IMPORT_SLOT("_AIL_set_redist_directory@4", swg_iat_AIL_set_redist_directory_4)
IMPORT_SLOT("_AIL_set_sample_loop_block@12", swg_iat_AIL_set_sample_loop_block_12)
IMPORT_SLOT("_AIL_set_sample_loop_count@8", swg_iat_AIL_set_sample_loop_count_8)
IMPORT_SLOT("_AIL_set_sample_ms_position@8", swg_iat_AIL_set_sample_ms_position_8)
IMPORT_SLOT("_AIL_set_sample_playback_rate@8", swg_iat_AIL_set_sample_playback_rate_8)
IMPORT_SLOT("_AIL_set_sample_reverb_levels@12", swg_iat_AIL_set_sample_reverb_levels_12)
IMPORT_SLOT("_AIL_set_sample_volume_levels@12", swg_iat_AIL_set_sample_volume_levels_12)
IMPORT_SLOT("_AIL_set_stream_loop_block@12", swg_iat_AIL_set_stream_loop_block_12)
IMPORT_SLOT("_AIL_set_stream_loop_count@8", swg_iat_AIL_set_stream_loop_count_8)
IMPORT_SLOT("_AIL_set_stream_ms_position@8", swg_iat_AIL_set_stream_ms_position_8)
IMPORT_SLOT("_AIL_set_stream_playback_rate@8", swg_iat_AIL_set_stream_playback_rate_8)
IMPORT_SLOT("_AIL_set_stream_reverb_levels@12", swg_iat_AIL_set_stream_reverb_levels_12)
IMPORT_SLOT("_AIL_set_stream_volume_levels@12", swg_iat_AIL_set_stream_volume_levels_12)
IMPORT_SLOT("_AIL_shutdown@0", swg_iat_AIL_shutdown_0)
IMPORT_SLOT("_AIL_start_3D_sample@4", swg_iat_AIL_start_3D_sample_4)
IMPORT_SLOT("_AIL_start_sample@4", swg_iat_AIL_start_sample_4)
IMPORT_SLOT("_AIL_start_stream@4", swg_iat_AIL_start_stream_4)
IMPORT_SLOT("_AIL_startup@0", swg_iat_AIL_startup_0)
IMPORT_SLOT("_AIL_stop_3D_sample@4", swg_iat_AIL_stop_3D_sample_4)
IMPORT_SLOT("_AIL_stop_sample@4", swg_iat_AIL_stop_sample_4)
IMPORT_SLOT("_AIL_stream_ms_position@12", swg_iat_AIL_stream_ms_position_12)
IMPORT_SLOT("_AIL_stream_playback_rate@4", swg_iat_AIL_stream_playback_rate_4)
IMPORT_SLOT("_AIL_stream_status@4", swg_iat_AIL_stream_status_4)
IMPORT_SLOT("_AIL_stream_volume_levels@12", swg_iat_AIL_stream_volume_levels_12)
IMPORT_SLOT("_AIL_unlock@0", swg_iat_AIL_unlock_0)

// ----------------------------------------------------------------------

#define ORIGINAL_FUNCTION(name) \
	extern "C" __declspec(naked, noinline) void name() { __asm { __asm int 3 __asm int 3 __asm int 3 __asm int 3 __asm int 3 __asm int 3 __asm int 3 __asm int 3 } }

ORIGINAL_FUNCTION(deflate)
ORIGINAL_FUNCTION(deflateEnd)
ORIGINAL_FUNCTION(deflateInit_)
ORIGINAL_FUNCTION(inflate)
ORIGINAL_FUNCTION(inflateEnd)
ORIGINAL_FUNCTION(inflateInit_)
ORIGINAL_FUNCTION(xmlAddChild)
ORIGINAL_FUNCTION(xmlCleanupParser)
ORIGINAL_FUNCTION(xmlDocGetRootElement)
ORIGINAL_FUNCTION(xmlFreeDoc)
ORIGINAL_FUNCTION(xmlMemSetup)
ORIGINAL_FUNCTION(xmlNewNode)
ORIGINAL_FUNCTION(xmlNewProp)
ORIGINAL_FUNCTION(xmlNewText)
ORIGINAL_FUNCTION(xmlParseMemory)

// ======================================================================
// The headers of our runtime turn every printf to a stream into a call of __stdio_common_vfprintf.
// The streams belong to the original's runtime (fopen and the rest jump there), so the call goes to
// the original vfprintf 0x01322487. stdin, stdout and stderr of our runtime become entries of the
// original stream table 0x018F0EE8 (printf 0x01322383 uses the second one, 0x018F0F08).

extern "C" void *__cdecl __acrt_iob_func(unsigned);

namespace
{
	void *originalStream(void *stream)
	{
		for (unsigned i = 0; i < 3; ++i)
			if (stream == __acrt_iob_func(i))
				return reinterpret_cast<char *>(0x018F0EE8) + i * 32;
		return stream;
	}

	int originalVfprintf(void *stream, char const *format, char *arguments)
	{
		return reinterpret_cast<int (__cdecl *)(void *, char const *, char *)>(0x01322487)(originalStream(stream), format, arguments);
	}
}

extern "C" int __cdecl __stdio_common_vfprintf(unsigned __int64, void *stream, char const *format, void *, char *arguments)
{
	return originalVfprintf(stream, format, arguments);
}

extern "C" int __cdecl __stdio_common_vfprintf_s(unsigned __int64, void *stream, char const *format, void *, char *arguments)
{
	return originalVfprintf(stream, format, arguments);
}

extern "C" int __cdecl __stdio_common_vfprintf_p(unsigned __int64, void *stream, char const *format, void *, char *arguments)
{
	return originalVfprintf(stream, format, arguments);
}

// ======================================================================
