# arspand_git_checkout(<dir> <url> <ref>)
# Shallow-fetches <ref> (branch, tag or full commit id) of <url> into <dir>. Does nothing when <dir>
# already holds a checkout of the same ref. Needs git in PATH; no submodules, no history.
function(arspand_git_checkout dir url ref)
    find_package(Git REQUIRED)
    if(EXISTS "${dir}/.arspand-ref")
        file(READ "${dir}/.arspand-ref" have)
        string(STRIP "${have}" have)
        if(have STREQUAL "${url} ${ref}")
            return()
        endif()
    endif()

    message(STATUS "ArsPandCore: fetching ${url} @ ${ref} -> ${dir}")
    file(MAKE_DIRECTORY "${dir}")
    foreach(args
            "init;-q"
            "remote;add;origin;${url}"
            "fetch;-q;--depth;1;origin;${ref}"
            "checkout;-q;--force;FETCH_HEAD")
        execute_process(COMMAND "${GIT_EXECUTABLE}" ${args}
            WORKING_DIRECTORY "${dir}" RESULT_VARIABLE rc ERROR_VARIABLE err)
        if(NOT rc EQUAL 0)
            # "remote add" fails when the directory was initialised by an earlier attempt: that is fine
            if(args MATCHES "^remote;add")
                execute_process(COMMAND "${GIT_EXECUTABLE}" remote set-url origin "${url}" WORKING_DIRECTORY "${dir}")
            else()
                message(FATAL_ERROR "ArsPandCore: git ${args} failed in ${dir}: ${err}")
            endif()
        endif()
    endforeach()
    file(WRITE "${dir}/.arspand-ref" "${url} ${ref}\n")
endfunction()
