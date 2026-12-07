fd_dict_dcca_3gpp_target = shared_module('dict_dcca_3gpp',
    sources : [files(
      'dict_dcca_3gpp.c',
      'add_avps.c')],
    include_directories : freeDiameter_includes,
    dependencies : libfdcore_dep,
    name_prefix : '',
    name_suffix : 'fdx',
    install : true,
    install_dir : freeDiameter_extensionsdir)

fd_dcca_3gpp_extension_targets = [fd_dict_dcca_3gpp_target]
