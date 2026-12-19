project(
    'amd-ras-manager',
    'cpp',
    default_options: ['warning_level=3', 'werror=true', 'cpp_std=c++23'],
    license: 'Apache-2.0',
    version: '1.0',
)

config_file = get_option('config_file')
platform_default_file = get_option('platform_default_file')
src_platform_default_file = get_option('src_platform_default_file')
src_config_file = get_option('src_config_file')
ras_dir = get_option('ras_dir')
index_file = get_option('index_file')

cpp_args = [
    '-DCONFIG_FILE="' + config_file + '"',
    '-DPLATFORM_DEFAULT_FILE="' + platform_default_file + '"',
    '-DSRC_PLATFORM_DEFAULT_FILE="' + src_platform_default_file + '"',
    '-DSRC_CONFIG_FILE="' + src_config_file + '"',
    '-DINDEX_FILE="' + index_file + '"',
    '-DSRC_CONFIG_FILE="' + src_config_file + '"',
    '-DRAS_DIR="' + ras_dir + '"',
    '-DAPML',
]

libdir = meson.current_source_dir() + './lib/'
cpp = meson.get_compiler('cpp')
apml_dep = cpp.find_library('apml64', dirs: libdir)

boost_args = [
    '-DBOOST_ALL_NO_LIB',
    '-DBOOST_ASIO_DISABLE_THREADS',
    '-DBOOST_ERROR_CODE_HEADER_ONLY',
    '-DBOOST_NO_RTTI',
    '-DBOOST_NO_TYPEID',
    '-DBOOST_SYSTEM_NO_DEPRECATED',
]

deps = [
    dependency('libgpiodcxx', default_options: ['bindings=cxx']),
    dependency('boost'),
    dependency('phosphor-dbus-interfaces'),
    dependency('phosphor-logging'),
    dependency('sdbusplus'),
    dependency('libsystemd'),
    dependency('nlohmann_json', include_type: 'system'),
    apml_dep,
]

apml_nda = get_option('apml-nda')
if apml_nda
    add_project_arguments('-DAPML_NDA', language: 'cpp')
endif

sources = [
    'src/config_manager.cpp',
    'src/main.cpp',
    'src/base_manager.cpp',
    'src/apml_manager.cpp',
    'src/pldm_manager.cpp',
    'src/utils/util.cpp',
    'src/utils/cper.cpp',
    'src/crashdump_manager.cpp',
]

executable(
    'amd-ras-manager',
    sources,
    include_directories: include_directories('include'),
    dependencies: deps,
    cpp_args: cpp_args + boost_args,
    install: true,
    install_dir: get_option('bindir'),
)

ras_config_dir = join_paths(get_option('datadir'), 'amd-bmc-ras')

install_data(
    [
        join_paths(meson.current_source_dir(), 'config', 'ras_config.json'),
        join_paths(meson.current_source_dir(), 'config', 'platform_default.json'),
        join_paths(meson.current_source_dir(), 'config', 'amd_ras_gpio_config0.json'),
        join_paths(meson.current_source_dir(), 'config', 'amd_ras_gpio_config1.json'),
        join_paths(meson.current_source_dir(), 'config', 'amd_ras_gpio_config2.json'),
    ],
    install_dir: ras_config_dir
)

systemd = dependency('systemd')

install_data(
    ['service_files/com.amd.RAS@.service'],
    install_dir: systemd.get_pkgconfig_variable('systemdsystemunitdir'),
)

if get_option('tests')
    gtest_dep = dependency('gtest', main: true)
    test_sources = []
    foreach s : sources
        if s != 'src/main.cpp'
            test_sources += s
        endif
    endforeach
    # The tests read the config from the source tree, not from /usr/share.
    test_cpp_args = []
    foreach a : cpp_args
        if not a.startswith('-DSRC_CONFIG_FILE') and not a.startswith('-DSRC_PLATFORM_DEFAULT_FILE')
            test_cpp_args += a
        endif
    endforeach
    test_cpp_args += '-DSRC_CONFIG_FILE="' + meson.current_source_dir() + '/config/ras_config.json"'
    test_cpp_args += '-DSRC_PLATFORM_DEFAULT_FILE="' + meson.current_source_dir() + '/config/platform_default.json"'
    wrap_args = []
    foreach f : [
        'esmi_oob_read_byte',
        'esmi_oob_write_byte',
        'esmi_oob_cpuid',
        'read_ras_df_err_validity_check',
        'read_ras_df_err_dump',
        'sleep',
    ]
        wrap_args += '-Wl,--wrap=' + f
    endforeach
    test_exe = executable(
        'control-plane-test',
        test_sources + ['tests/fake_apml.cpp', 'tests/control_plane_test.cpp'],
        include_directories: include_directories('include', 'tests'),
        dependencies: deps + [gtest_dep],
        cpp_args: test_cpp_args + boost_args + ['-fno-access-control', '-include', 'cstddef'],
        link_args: wrap_args,
        build_by_default: false,
    )
    test('control-plane', test_exe)
endif
