# Runs `ar -M < script` (merges static libraries on Linux / Android / MinGW):
#   cmake -DAR=<ar> -DSCRIPT=<mri script> -P RunMri.cmake
execute_process(COMMAND "${AR}" -M INPUT_FILE "${SCRIPT}" RESULT_VARIABLE rc ERROR_VARIABLE err)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "merging static libraries failed (${rc}): ${err}")
endif()
