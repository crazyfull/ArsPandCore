# arspand_add_bundle(<target> <name> <lib>...)
# Merges static libraries into ONE archive, ${CMAKE_BINARY_DIR}/bundle/<prefix><name><suffix>, so an
# application links a single file. <lib> is a target name or a path to a .a / .lib file.
# Sets ARSPAND_BUNDLE_FILE (parent scope) to the result.
function(arspand_add_bundle target name)
    set(inputs "")
    foreach(lib ${ARGN})
        if(TARGET ${lib})
            list(APPEND inputs "$<TARGET_FILE:${lib}>")
        else()
            list(APPEND inputs "${lib}")
        endif()
    endforeach()

    set(out "${CMAKE_BINARY_DIR}/bundle/${CMAKE_STATIC_LIBRARY_PREFIX}${name}${CMAKE_STATIC_LIBRARY_SUFFIX}")

    if(APPLE)
        find_program(ARSPAND_LIBTOOL libtool REQUIRED)
        set(merge_command "${ARSPAND_LIBTOOL}" -static -o "${out}" ${inputs})
    elseif(MSVC)
        # for MSVC CMAKE_AR is lib.exe
        set(merge_command "${CMAKE_AR}" /nologo "/OUT:${out}" ${inputs})
    else()
        set(script "${CMAKE_BINARY_DIR}/bundle/${name}.mri")
        set(script_text "CREATE ${out}\n")
        foreach(input ${inputs})
            string(APPEND script_text "ADDLIB ${input}\n")
        endforeach()
        string(APPEND script_text "SAVE\nEND\n")
        file(GENERATE OUTPUT "${script}" CONTENT "${script_text}")
        set(merge_command "${CMAKE_COMMAND}" "-DAR=${CMAKE_AR}" "-DSCRIPT=${script}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/RunMri.cmake")
    endif()

    add_custom_command(OUTPUT "${out}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_BINARY_DIR}/bundle"
        COMMAND "${CMAKE_COMMAND}" -E remove -f "${out}"
        COMMAND ${merge_command}
        DEPENDS ${inputs}
        COMMENT "Merging static libraries into ${out}"
        VERBATIM COMMAND_EXPAND_LISTS)
    add_custom_target(${target} ALL DEPENDS "${out}")
    # explicit: the generator expressions above do not create target dependencies with every generator
    foreach(lib ${ARGN})
        if(TARGET ${lib})
            add_dependencies(${target} ${lib})
        endif()
    endforeach()
    set(ARSPAND_BUNDLE_FILE "${out}" PARENT_SCOPE)
endfunction()
